# Hosted wallet that sleeps

One Google Cloud server behind Cloudflare. It is off unless somebody uses it.

- **Wake:** a visit passes Cloudflare Access, and `deploy/cloudflare/waker`
  starts the server and shows a page that reloads until the wallet answers.
- **Sleep:** `sleep.sh` powers it off after 30 minutes without a request, and
  never while a transfer is unfinished.
- **Reach:** no inbound port except SSH from Google's identity-aware proxy.
  cloudflared connects outwards.
- **Storage:** the disk and its daily snapshots are encrypted with a Cloud KMS
  key in this project.

Every signer runs on this one server, so whoever controls the server or the
Google project controls the wallet. Keep small amounts in it until signers run
on separate machines (`docs/production-deployment.md`).

## Set up

1. In Cloudflare, make one Access application covering the wallet's host name
   and its approver page's. Then `terraform init && terraform apply` in this
   directory; it asks for the project, the Access issuer and AUD, and your email
   domain.
2. Copy the source and install it (the first build takes a while):

   ```bash
   git archive --format=tar.gz -o oic.tar.gz HEAD
   gcloud compute scp --tunnel-through-iap oic.tar.gz oic-wallet:
   gcloud compute ssh --tunnel-through-iap oic-wallet
   sudo mkdir -p /opt/oic && sudo tar -xzf oic.tar.gz -C /opt/oic
   sudo /opt/oic/deploy/gcp/install.sh
   ```

3. In Cloudflare: a tunnel without public host names, and two Workers VPC services on it, `127.0.0.1:4174` (console) and
   `127.0.0.1:8788` (approver). The approver page must be a subdomain of the
   wallet's name, or approval keys do not work there.
4. On the server, fill in `/etc/oic/wallet.env` and put the tunnel's token in
   `/etc/oic/tunnel-token` (both root, mode 0600).
5. Create the wallet. You choose the approver passphrase at a hidden prompt:

   ```bash
   sudo runuser -u oic -- bash -c 'set -a; . <(cat /dev/fd/3); /opt/oic/scripts/oic-up.sh init' 3< <(sudo cat /etc/oic/wallet.env)
   sudo systemctl enable --now oic-stack oic-console oic-tunnel oic-sleep.timer
   ```

6. Set the host names, service IDs and the two Terraform outputs in
   `deploy/cloudflare/waker/wrangler.jsonc`, and run `wrangler deploy`. It needs
   no key: Google accepts the visitor's own Access sign-in.

Transfers need two approvals from people other than the proposer, so add two
people's approval keys before sending.

## Backups

Never start a restored snapshot if the wallet signed anything after it was
taken: the old copy does not know about that payment. Rehearse a restore on a
separate server with the original powered off.

## Checks

```bash
bash deploy/gcp/test-sleep.sh
node --test deploy/cloudflare/waker/waker.test.mjs
```
