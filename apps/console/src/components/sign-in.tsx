"use client";

/**
 * Full-page sign-in for the local console (RFC 004 S02, F7).
 *
 * Shows the first-administrator form while no account exists
 * (`bootstrap_required`), otherwise passkey sign-in, with links to accept an
 * invitation by registering a passkey and to sign in with a password
 * instead. Calls `onSignedIn` after the server sets the session cookie.
 * Console login grants no approval, administrative or signing authority.
 *
 * Verify: `npm test -- --test-name-pattern "passkey sign-in"` for the routes;
 * open `http://localhost:4174` signed out to inspect the screen.
 */
import { useState } from "react";
import { KeyRound, LockKeyhole } from "lucide-react";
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

type Mode = "bootstrap" | "passkey" | "login" | "enroll";

/** Sign-in card. Shows bootstrap when `bootstrapRequired`, otherwise login
 * and invitation enrollment; calls `onSignedIn` once a session exists. */
export function SignIn({
  bootstrapRequired,
  onSignedIn,
}: {
  bootstrapRequired: boolean;
  onSignedIn: () => void;
}) {
  const [mode, setMode] = useState<Mode>(bootstrapRequired ? "bootstrap" : "passkey");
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
      if (mode === "passkey") {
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
    <main id="main" className="mx-auto flex min-h-screen max-w-md flex-col justify-center gap-6 p-6">
      <p role="note" className="rounded-lg border border-warning-border bg-warning-surface px-3 py-2 text-sm text-warning">
        <strong>Not audited — never use with real funds.</strong> Testnets only; mainnet stays off until an admin quorum turns it on.
      </p>
      <div className="flex items-center gap-2 text-sm font-medium">
        <span className="console-mark" aria-hidden="true" />
        The Singularity · local custody console
      </div>
      <Card>
        <CardHeader>
          <KeyRound className="size-5 text-muted-foreground" aria-hidden="true" />
          <CardTitle>
            <h1 className="font-heading text-2xl font-normal">
              {mode === "bootstrap"
                ? "Create the first security administrator"
                : mode === "enroll"
                  ? "Accept an invitation"
                  : mode === "login"
                    ? "Sign in with a password"
                    : "Sign in"}
            </h1>
          </CardTitle>
          <CardDescription>
            {mode === "bootstrap"
              ? "No console account exists yet. Read the one-time code from the bootstrap-code file in this console's state directory (OIC_CONSOLE_STATE_DIR). The file is deleted once used."
              : mode === "enroll"
                ? "Use the username and one-time code an admin gave you, then register a passkey on this device. Codes expire after 24 hours."
                : mode === "login"
                  ? "For the first administrator and accounts created before passkeys. Add a passkey once signed in."
                  : "Use the passkey registered to your account. Console identity only: approving a transfer still needs your approval passkey in the independent approver."}
          </CardDescription>
        </CardHeader>
        <CardContent>
          <form className="space-y-4" onSubmit={(e) => void submit(e)}>
            {mode === "bootstrap" && field("bootstrap_code", "Bootstrap code", "password")}
            {field(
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
                <AlertTitle>Not signed in</AlertTitle>
                <AlertDescription>{error}</AlertDescription>
              </Alert>
            )}
            <Button type="submit" className="h-11 w-full" disabled={busy}>
              {mode === "bootstrap"
                ? "Create administrator"
                : mode === "enroll"
                  ? "Register a passkey and sign in"
                  : mode === "login"
                    ? "Sign in"
                    : "Sign in with passkey"}
            </Button>
            {mode === "passkey" && (
              <p className="text-xs text-muted-foreground">
                Your browser asks for Touch ID, Face ID, Windows Hello or a security key.
              </p>
            )}
          </form>
          {!bootstrapRequired && (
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
        Five failed sign-ins lock an account for 15 minutes. Sessions last 8 hours.
      </p>
    </main>
  );
}
