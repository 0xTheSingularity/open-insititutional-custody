# One wallet server that is off unless somebody uses it. See README.md.
#
# Nothing on the internet can connect to it: the only inbound rule is SSH from
# Google's identity-aware proxy, and cloudflared connects outwards. The server
# has no service account, so a break-in there gains no Google Cloud access.

terraform {
  required_version = ">= 1.5"
  required_providers {
    google = {
      source  = "hashicorp/google"
      version = "~> 6.0"
    }
  }
}

variable "project" { type = string }
variable "access_issuer" {
  type        = string
  description = "https://TEAM.cloudflareaccess.com"
}
variable "access_audience" {
  type        = string
  description = "AUD tag of the wallet's Cloudflare Access application"
}
variable "email_domain" { type = string }
variable "region" {
  type    = string
  default = "us-east4"
}
variable "machine_type" {
  type    = string
  default = "e2-standard-2"
}
variable "snapshot_days" {
  type    = number
  default = 14
}

locals {
  zone = "${var.region}-b"
}

provider "google" {
  project = var.project
  region  = var.region
}

data "google_project" "this" {}

resource "google_project_service" "api" {
  for_each           = toset(["compute.googleapis.com", "cloudkms.googleapis.com", "iam.googleapis.com", "iap.googleapis.com", "sts.googleapis.com"])
  service            = each.key
  disable_on_destroy = false
}

# The disk and its snapshots are encrypted with this key. Disabling the key
# makes both unreadable, and the server cannot start.
resource "google_kms_key_ring" "wallet" {
  name       = "oic-wallet"
  location   = var.region
  depends_on = [google_project_service.api]
}

resource "google_kms_crypto_key" "disk" {
  name            = "disk"
  key_ring        = google_kms_key_ring.wallet.id
  rotation_period = "7776000s" # 90 days
  lifecycle { prevent_destroy = true }
}

resource "google_kms_crypto_key_iam_member" "compute" {
  crypto_key_id = google_kms_crypto_key.disk.id
  role          = "roles/cloudkms.cryptoKeyEncrypterDecrypter"
  member        = "serviceAccount:service-${data.google_project.this.number}@compute-system.iam.gserviceaccount.com"
}

resource "google_compute_network" "wallet" {
  name                    = "oic-wallet"
  auto_create_subnetworks = false
  depends_on              = [google_project_service.api]
}

resource "google_compute_subnetwork" "wallet" {
  name          = "oic-wallet"
  network       = google_compute_network.wallet.id
  ip_cidr_range = "10.20.0.0/28"
}

resource "google_compute_firewall" "iap_ssh" {
  name          = "oic-wallet-iap-ssh"
  network       = google_compute_network.wallet.id
  source_ranges = ["35.235.240.0/20"] # Google's identity-aware proxy
  allow {
    protocol = "tcp"
    ports    = ["22"]
  }
}

resource "google_compute_disk" "wallet" {
  name  = "oic-wallet"
  zone  = local.zone
  type  = "pd-balanced"
  size  = 50
  image = "debian-cloud/debian-12"
  disk_encryption_key { kms_key_self_link = google_kms_crypto_key.disk.id }
  depends_on = [google_kms_crypto_key_iam_member.compute]
  lifecycle {
    prevent_destroy = true
    ignore_changes  = [image]
  }
}

resource "google_compute_instance" "wallet" {
  name                      = "oic-wallet"
  zone                      = local.zone
  machine_type              = var.machine_type
  deletion_protection       = true
  allow_stopping_for_update = true

  boot_disk {
    source      = google_compute_disk.wallet.id
    auto_delete = false
  }

  # An address for outgoing connections only; it costs less than Cloud NAT.
  network_interface {
    subnetwork = google_compute_subnetwork.wallet.id
    access_config {}
  }

  shielded_instance_config {
    enable_secure_boot = true
  }

  metadata = {
    enable-oslogin         = "TRUE"
    block-project-ssh-keys = "TRUE"
  }

  # The server powers itself off and the waker starts it again.
  lifecycle { ignore_changes = [desired_status] }
}

resource "google_compute_resource_policy" "daily" {
  name   = "oic-wallet-daily"
  region = var.region
  snapshot_schedule_policy {
    schedule {
      daily_schedule {
        days_in_cycle = 1
        start_time    = "08:00"
      }
    }
    retention_policy {
      max_retention_days    = var.snapshot_days
      on_source_disk_delete = "KEEP_AUTO_SNAPSHOTS"
    }
  }
  depends_on = [google_project_service.api]
}

resource "google_compute_disk_resource_policy_attachment" "daily" {
  name = google_compute_resource_policy.daily.name
  disk = google_compute_disk.wallet.name
  zone = local.zone
}

# The Cloudflare waker has no key. Google accepts a Cloudflare Access sign-in to
# this one application by somebody on the team, and all it allows is seeing and
# starting this one server.
resource "google_iam_workload_identity_pool" "wallet" {
  workload_identity_pool_id = "oic-wallet"
  display_name              = "Wallet sign-ins"
  depends_on                = [google_project_service.api]
}

resource "google_iam_workload_identity_pool_provider" "access" {
  workload_identity_pool_id          = google_iam_workload_identity_pool.wallet.workload_identity_pool_id
  workload_identity_pool_provider_id = "cloudflare-access"
  attribute_mapping                  = { "google.subject" = "assertion.sub" }
  attribute_condition                = "assertion.email.endsWith('@${var.email_domain}')"
  oidc {
    issuer_uri        = var.access_issuer
    allowed_audiences = [var.access_audience]
  }
}

resource "google_project_iam_custom_role" "waker" {
  role_id     = "oicWaker"
  title       = "Start the wallet server"
  permissions = ["compute.instances.get", "compute.instances.start"]
}

resource "google_compute_instance_iam_member" "waker" {
  zone          = local.zone
  instance_name = google_compute_instance.wallet.name
  role          = google_project_iam_custom_role.waker.id
  member        = "principalSet://iam.googleapis.com/${google_iam_workload_identity_pool.wallet.name}/*"
}

# Unlocks the state of the wallet on Cloudflare (deploy/cloudflare/wallet).
# Only a team member's Access sign-in can use it. Losing it loses the wallet.
resource "google_kms_crypto_key" "state" {
  name            = "state"
  key_ring        = google_kms_key_ring.wallet.id
  rotation_period = "7776000s" # 90 days; older versions still decrypt
  lifecycle { prevent_destroy = true }
}

resource "google_kms_crypto_key_iam_member" "state" {
  crypto_key_id = google_kms_crypto_key.state.id
  role          = "roles/cloudkms.cryptoKeyEncrypterDecrypter"
  member        = "principalSet://iam.googleapis.com/${google_iam_workload_identity_pool.wallet.name}/*"
}

output "instance" { value = google_compute_instance.wallet.id }
output "waker_provider" { value = google_iam_workload_identity_pool_provider.access.name }
output "state_key" { value = google_kms_crypto_key.state.id }
