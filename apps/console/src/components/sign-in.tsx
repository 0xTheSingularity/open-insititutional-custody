"use client";

/**
 * Full-page sign-in for the local console (RFC 004 S02, F7).
 *
 * Shows the first-administrator form while no account exists
 * (`bootstrap_required`), otherwise sign-in, with a tab to accept an
 * invitation. Calls `onSignedIn` after the server sets the session cookie.
 * Console login grants no approval, administrative or signing authority.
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

type Mode = "bootstrap" | "login" | "enroll";

/** Sign-in card. Shows bootstrap when `bootstrapRequired`, otherwise login
 * and invitation enrollment; calls `onSignedIn` once a session exists. */
export function SignIn({
  bootstrapRequired,
  onSignedIn,
}: {
  bootstrapRequired: boolean;
  onSignedIn: () => void;
}) {
  const [mode, setMode] = useState<Mode>(bootstrapRequired ? "bootstrap" : "login");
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
      if (mode !== "login" && fields.password !== fields.confirm)
        throw new Error("The two passwords differ.");
      const { confirm: _confirm, ...body } = fields;
      await consoleApi(`session/${mode}`, "POST", body);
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
                  : "Sign in"}
            </h1>
          </CardTitle>
          <CardDescription>
            {mode === "bootstrap"
              ? "No console account exists yet. Read the one-time code from the bootstrap-code file in this console's state directory (OIC_CONSOLE_STATE_DIR). The file is deleted once used."
              : mode === "enroll"
                ? "Use the username and one-time code a security administrator gave you. Codes expire after 24 hours."
                : "Console identity only. Approval and administrative votes stay in the independent verifier."}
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
            {field("password", "Password", "password", mode === "login" ? undefined : "12 to 256 bytes.")}
            {mode !== "login" && field("confirm", "Repeat password", "password")}
            {error && (
              <Alert variant="destructive" role="alert">
                <AlertTitle>Not signed in</AlertTitle>
                <AlertDescription>{error}</AlertDescription>
              </Alert>
            )}
            <Button type="submit" className="h-11 w-full" disabled={busy}>
              {mode === "bootstrap" ? "Create administrator" : mode === "enroll" ? "Set password and sign in" : "Sign in"}
            </Button>
          </form>
          {!bootstrapRequired && (
            <Button
              variant="link"
              className="mt-3 px-0"
              onClick={() => {
                setMode(mode === "login" ? "enroll" : "login");
                setError("");
              }}
            >
              {mode === "login" ? "I have an invitation code" : "Back to sign in"}
            </Button>
          )}
        </CardContent>
      </Card>
      <p className="flex items-center gap-2 text-xs text-muted-foreground">
        <LockKeyhole className="size-3.5" aria-hidden="true" />
        Five wrong passwords lock an account for 15 minutes. Sessions last 8 hours.
      </p>
    </main>
  );
}
