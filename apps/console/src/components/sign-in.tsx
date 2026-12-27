"use client";

/**
 * Full-page sign-in for the local console (RFC 004 S02, F7).
 *
 * Shows the first-administrator form while no account exists
 * (`bootstrap_required`), otherwise passkey sign-in, with links to accept an
 * invitation by registering a passkey and to sign in with a password
 * instead. With company sign-in (`sso`) it shows one ETO SSO button and
 * nothing else. Calls `onSignedIn` after the server sets the session cookie.
 * Console login grants no approval, administrative or signing authority.
 *
 * Verify: `npm test -- --test-name-pattern "passkey sign-in"` for the routes;
 * open `http://localhost:4174` signed out to inspect the screen.
 */
import { useState } from "react";
import Link from "next/link";
import { ArrowRight, LockKeyhole } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import {
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from "@/components/ui/card";
import { consoleApi } from "@/lib/console-client";
import { createPasskey, getPasskey, type CreateOptions, type GetOptions } from "@/lib/passkey-client";

type Mode = "bootstrap" | "passkey" | "login" | "enroll" | "sso" | "add-passkey";

/** Sign-in card. Shows bootstrap when `bootstrapRequired`, otherwise login
 * and invitation enrollment; calls `onSignedIn` once a session exists. */
export function SignIn({
  bootstrapRequired,
  sso,
  addPasskey = false,
  onSignedIn,
}: {
  bootstrapRequired: boolean;
  sso: { domain: string } | null;
  /** Signed in with ETO SSO, but without a passkey yet. */
  addPasskey?: boolean;
  onSignedIn: () => void;
}) {
  const [mode, setMode] = useState<Mode>(addPasskey ? "add-passkey" : sso ? "sso" : bootstrapRequired ? "bootstrap" : "passkey");
  const [fields, setFields] = useState<Record<string, string>>({});
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const set = (key: string) => (event: React.ChangeEvent<HTMLInputElement>) =>
    setFields((f) => ({ ...f, [key]: event.target.value }));

  async function submit(event: React.FormEvent) {
    event.preventDefault();
    setBusy(true);
    setError("");
    try {
      if (mode === "sso") {
        await consoleApi("session/sso", "POST", {});
      } else if (mode === "add-passkey") {
        const credential = await createPasskey(await consoleApi<CreateOptions>("passkeys/options", "POST"));
        await consoleApi("passkeys", "POST", { credential, label: "Passkey" });
      } else if (mode === "passkey") {
        const options = await consoleApi<GetOptions>("session/passkey/options", "POST", { username: fields.username ?? "" });
        const credential = await getPasskey(options);
        await consoleApi("session/passkey/login", "POST", { username: fields.username, credential });
      } else if (mode === "enroll") {
        const invitation = { username: fields.username ?? "", invite_code: fields.invite_code ?? "" };
        const options = await consoleApi<CreateOptions>("session/passkey/enroll-options", "POST", invitation);
        const credential = await createPasskey(options);
        await consoleApi("session/passkey/enroll", "POST", { ...invitation, credential });
      } else {
        if (mode !== "login" && fields.password !== fields.confirm)
          throw new Error("The two passwords differ.");
        const { confirm: _confirm, ...body } = fields;
        await consoleApi(`session/${mode}`, "POST", body);
      }
      onSignedIn();
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setBusy(false);
    }
  }

  const field = (key: string, label: string, type = "text", hint?: string) => (
    <div className="space-y-2">
      <Label htmlFor={`signin-${key}`}>{label}</Label>
      <Input
        id={`signin-${key}`}
        type={type}
        required
        autoComplete={
          type === "password" ? (mode === "login" ? "current-password" : "new-password") : key === "username" ? "username" : "off"
        }
        value={fields[key] ?? ""}
        onChange={set(key)}
        aria-describedby={hint ? `signin-${key}-hint` : undefined}
      />
      {hint && (
        <p id={`signin-${key}-hint`} className="text-xs text-muted-foreground">
          {hint}
        </p>
      )}
    </div>
  );

  return (
    <main id="main" className="grid min-h-screen lg:grid-cols-[minmax(0,1fr)_minmax(26rem,34rem)]">
      <div className="flex min-w-0 flex-col justify-between gap-10 border-b pt-6 lg:border-r lg:border-b-0 lg:pt-10">
        <div className="flex items-center gap-2.5 px-6 text-[17px] font-medium tracking-tight lg:px-12">
          <span className="console-mark" aria-hidden="true" />
          The Singularity
        </div>
        <div className="px-6 lg:px-12">
          <p className="max-w-[14ch] text-4xl leading-[1.06] font-medium tracking-[-0.04em] text-balance lg:text-6xl">
            Custody console
          </p>
          <p className="mt-4 max-w-[40ch] text-muted-foreground">
            Start and follow transfers here. Approval happens on a separate page, with a separate key.
          </p>
        </div>
        <div className="ridge lg:h-56" aria-hidden="true" />
      </div>
      <div className="mx-auto flex w-full max-w-md flex-col justify-center gap-6 px-6 py-10">
      <Card>
        <CardHeader>
          <CardTitle>
            <h1 className="text-2xl font-medium">
              {mode === "bootstrap"
                ? "Create the first Admin"
                : mode === "enroll"
                  ? "Accept an invitation"
                  : mode === "login"
                    ? "Sign in with a password"
                    : mode === "add-passkey"
                      ? "Add your passkey"
                      : "Sign in"}
            </h1>
          </CardTitle>
          <CardDescription>
            {mode === "sso"
              ? `Use your @${sso?.domain} account. Approving a transfer still needs your own approval key.`
              : mode === "add-passkey"
              ? "You are signed in. Add a passkey to open the wallet. You confirm admin changes with it, and you only do this once."
              : mode === "bootstrap"
              ? "No console account exists yet. Read the one-time code from the bootstrap-code file in this console's state directory (OIC_CONSOLE_STATE_DIR). The file is deleted once used."
              : mode === "enroll"
                ? "Use the username and one-time code an admin gave you, then register a passkey on this device. Codes expire after 24 hours."
                : mode === "login"
                  ? "For the first administrator and accounts created before passkeys. Add a passkey once signed in."
                  : "Use the passkey registered to your account. This signs you in to the console only: approving a transfer needs your approver key, on a separate page."}
          </CardDescription>
        </CardHeader>
        <CardContent>
          <form className="space-y-4" onSubmit={(e) => void submit(e)}>
            {mode === "bootstrap" && field("bootstrap_code", "Bootstrap code", "password")}
            {mode !== "sso" && mode !== "add-passkey" && field(
              "username",
              "Username",
              "text",
              mode === "login" ? undefined : "3–64 lowercase letters, digits, dot, underscore or hyphen.",
            )}
            {mode === "bootstrap" && field("display_name", "Display name")}
            {mode === "enroll" && field("invite_code", "Invitation code", "password")}
            {(mode === "login" || mode === "bootstrap") &&
              field("password", "Password", "password", mode === "login" ? undefined : "12 to 256 bytes.")}
            {mode === "bootstrap" && field("confirm", "Repeat password", "password")}
            {error && (
              <Alert variant="destructive" role="alert">
                <AlertTitle>{mode === "add-passkey" ? "Passkey not added" : "Not signed in"}</AlertTitle>
                <AlertDescription>{error}</AlertDescription>
              </Alert>
            )}
            <Button type="submit" className="h-11 w-full justify-between" disabled={busy}>
              {mode === "sso"
                ? "Continue with ETO SSO"
                : mode === "add-passkey"
                ? "Add passkey"
                : mode === "bootstrap"
                ? "Create administrator"
                : mode === "enroll"
                  ? "Register a passkey and sign in"
                  : mode === "login"
                    ? "Sign in"
                    : "Sign in with passkey"}
              <ArrowRight aria-hidden="true" />
            </Button>
            {(mode === "passkey" || mode === "add-passkey") && (
              <p className="text-xs text-muted-foreground">
                Your browser asks for Touch ID, Face ID, Windows Hello or a security key.
              </p>
            )}
          </form>
          {!bootstrapRequired && !sso && (
            <div className="mt-3 flex flex-wrap justify-between gap-2">
              {(mode === "passkey" ? (["enroll", "login"] as const) : (["passkey"] as const)).map((next) => (
                <Button
                  key={next}
                  variant="link"
                  className="px-0"
                  onClick={() => {
                    setMode(next);
                    setError("");
                  }}
                >
                  {next === "enroll" ? "Have an invitation?" : next === "login" ? "Use a password instead" : "Back to passkey sign-in"}
                </Button>
              ))}
            </div>
          )}
        </CardContent>
      </Card>
      <p className="flex items-center gap-2 text-xs text-muted-foreground">
        <LockKeyhole className="size-3.5" aria-hidden="true" />
        {sso ? "You stay signed in for 8 hours." : "Five failed sign-ins lock an account for 15 minutes. Sessions last 8 hours."}
      </p>
      <p className="text-sm">
        New here?{" "}
        <Link className="underline underline-offset-4" href="/guide">
          Read the how-to guide
        </Link>
      </p>
      </div>
    </main>
  );
}
