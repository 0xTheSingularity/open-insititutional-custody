import type { ReactNode } from "react";
import Link from "next/link";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import { TransferSteps } from "@/components/transfer-steps";
import { ExternalLink } from "@/components/wallet-holdings";
import { screens } from "@/lib/navigation";

const sections = [
  { id: "basics", label: "How the wallet works" },
  { id: "roles", label: "Who does what" },
  { id: "sign-in", label: "Sign in the first time" },
  { id: "invite", label: "Invite someone" },
  { id: "admin-keys", label: "Take over Admin signing" },
  { id: "fund", label: "Add funds" },
  { id: "propose", label: "Propose a transfer" },
  { id: "approve", label: "Approve a transfer" },
  { id: "submit", label: "Submit and follow it" },
  { id: "problems", label: "Fix a problem" },
  { id: "screens", label: "Every screen" },
  { id: "words", label: "Words you will see" },
] as const;

const roleRows = [
  ["Admin", "Invites people, sets roles and rules, freezes a vault", "Start or submit a transfer, or change their own roles"],
  ["Proposer", "Starts, submits and cancels transfers", "Approve a transfer"],
  ["Approver", "Reviews transfers, then approves on the approver page", "Start or submit a transfer"],
  ["Viewer", "Sees balances and transfers", "Change anything"],
  ["Domain operator", "Runs a signer, records recovery drills, takes cases", "Start or approve a transfer"],
  ["Auditor", "Reads everything, including the audit log", "Change anything"],
];

const problems: [string, ReactNode][] = [
  [
    "It says only a Proposer can start a transfer",
    <>
      Your account does not have the Proposer role. An Admin can add it in <To href="/team" />.
      Admins cannot change their own roles, so a lone Admin needs a second login with the Proposer
      role.
    </>,
  ],
  [
    "Time ran out before the transfer was submitted",
    "Propose it again. Nothing was sent. Next time, have the Approver ready before you create it.",
  ],
  [
    "The Submit button is off",
    "The reason is listed under the buttons. Usually an approval is missing, or your account is not a Proposer.",
  ],
  [
    "Money was sent here but the balance has not changed",
    <>
      Check the transaction on the network first. If it is final there and the balance in{" "}
      <To href="/funding" /> stays the same, do not send it again. Look for an open case in{" "}
      <To href="/operations" /> and tell an Admin: the wallet&rsquo;s books need a correction.
    </>,
  ],
  [
    "A transfer says Outcome uncertain",
    "A signature or payment may already exist. Do not cancel it, and do not send a replacement. Use Check the network, and tell an Admin if it does not clear.",
  ],
  [
    "The recipient is not in the list",
    <>
      The wallet only sends to addresses in <To href="/destinations" />. An Admin
      adds it there, and a second Admin approves it under Pending changes.
    </>,
  ],
  [
    "You are locked out",
    "Five failed sign-ins lock an account for 15 minutes. If you lost your passkey, ask an Admin.",
  ],
];

const words = [
  ["Vault", "A pot of money with its own rules."],
  ["Passkey", "Signs you in with Touch ID, Face ID, Windows Hello or a security key. It does not approve transfers."],
  ["Approval key", "A second passkey, YubiKey or Ledger that approves transfers. It works only on the approver page."],
  ["Signers", "The separate services that each hold part of a wallet key. Several must agree before anything is signed."],
  ["Policy", "The rules for amounts, recipients and how many approvals are needed."],
  ["Intent", "The wallet's record of one proposed transfer. Its ID starts with intent-."],
  ["Submit", "Asks the signers to sign an approved transfer and send it to the network."],
  ["Final", "The network will not undo the transfer."],
  ["Reconciled", "The wallet's own books match the network."],
  ["Reserved", "Money held for a transfer that has not finished."],
];

/** A link to a screen, named exactly as the menu names it. */
function To({ href }: { href: string }) {
  const label = screens.find((s) => s.href === href)?.label ?? href;
  const className = "font-medium text-foreground underline underline-offset-4";
  // The Super wallet needs a full page load; see the shell's navigation.
  return href === "/wallet" ? (
    <a href={href} className={className}>{label}</a>
  ) : (
    <Link href={href} className={className}>{label}</Link>
  );
}

function Section({ id, children }: { id: (typeof sections)[number]["id"]; children: ReactNode }) {
  return (
    <section id={id} aria-labelledby={`${id}-title`} className="scroll-mt-8 space-y-4">
      <h2 id={`${id}-title`} className="text-2xl leading-tight font-medium">
        {sections.find((s) => s.id === id)?.label}
      </h2>
      {children}
    </section>
  );
}

function Steps({ who, children }: { who: string; children: ReactNode }) {
  return (
    <>
      <p className="text-muted-foreground">Who can do this: {who}</p>
      <ol className="list-decimal space-y-3 pl-5 marker:text-muted-foreground [&>li]:pl-2">{children}</ol>
    </>
  );
}

/** `/guide`: what the wallet is, who does what, and how to do each job. It
 * shows no wallet data, so people can read it before they first sign in. */
export function GuideView({ approverOrigin }: { approverOrigin?: string }) {
  return (
    <div className="grid gap-12 xl:grid-cols-[minmax(0,1fr)_13rem]">
      <div className="ridge -my-4 border-b xl:col-span-2" aria-hidden="true" />
      <nav aria-label="On this page" className="xl:order-last">
        <div className="xl:sticky xl:top-8">
          <p className="text-sm font-medium">On this page</p>
          <ul className="mt-2 grid gap-x-6 text-sm sm:grid-cols-2 xl:grid-cols-1">
            {sections.map((s) => (
              <li key={s.id}>
                <a
                  href={`#${s.id}`}
                  className="block py-1.5 text-muted-foreground underline-offset-4 hover:text-foreground hover:underline"
                >
                  {s.label}
                </a>
              </li>
            ))}
          </ul>
        </div>
      </nav>

      <article className="max-w-[70ch] min-w-0 space-y-14 text-[15px] leading-relaxed">
        <Section id="basics">
          <p>
            This is a shared wallet. This console can start a transfer but can never approve one. One
            person proposes it, another approves it on a separate page with their own key, and several
            signers sign it together.
          </p>
          <TransferSteps at={-1} who={["Proposer", "Approver", "Proposer", "The network"]} />
          <p>
            A new transfer has a short time limit, shown as a countdown on its page. If it is not
            approved and submitted in time, you propose it again. So agree on the transfer first and
            have your Approver ready.
          </p>
        </Section>

        <Section id="roles">
          <p>An Admin gives each person one or more roles in <To href="/team" />.</p>
          <Table aria-label="Roles">
            <TableHeader>
              <TableRow>
                <TableHead>Role</TableHead>
                <TableHead>Can</TableHead>
                <TableHead>Cannot</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {roleRows.map(([role, can, cannot]) => (
                <TableRow key={role}>
                  <TableCell className="align-top font-medium">{role}</TableCell>
                  <TableCell className="align-top whitespace-normal">{can}</TableCell>
                  <TableCell className="align-top whitespace-normal text-muted-foreground">{cannot}</TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
          <p>
            The Approver role lets someone see what is waiting. To approve, they also need an
            approval key that two Admins confirmed. The first person to use company sign-in is Admin,
            Proposer and Approver, and still cannot approve their own transfer.
          </p>
        </Section>

        <Section id="sign-in">
          <Steps who="anyone an Admin has added">
            <li>Open the wallet and sign in with your company Google account.</li>
            <li>Choose <b>Continue with ETO SSO</b>.</li>
            <li>Choose <b>Add passkey</b> and confirm with Touch ID, Face ID, Windows Hello or a security key. You do this once.</li>
          </Steps>
          <p>
            A session lasts 8 hours. On a wallet without company sign-in, choose <b>Have an
            invitation?</b> and enter the username and one-time code an Admin gave you.
          </p>
        </Section>

        <Section id="invite">
          <Steps who="Admin">
            <li>Open <To href="/team" /> and choose <b>Invite person</b>.</li>
            <li>Enter their company email and name, then pick their roles and vaults.</li>
            <li>Send them the wallet address and this guide. They can sign in right away.</li>
          </Steps>
          <p>
            Nobody can change their own roles or approve their own transfer. In a team of three where
            two approve, give everyone both Proposer and Approver, and make a second person Admin so
            they can add your roles.
          </p>
        </Section>

        <Section id="admin-keys">
          <p>
            At first the wallet server signs changes to addresses, limits and people by itself, once
            two Admins confirm them. Give each Admin their own key and it no longer can. Do this
            before the wallet holds real money.
          </p>
          <Steps who="three or more Admins">
            <li>Add everyone&apos;s approval keys first. It takes fewer signatures before the change.</li>
            <li>Each Admin opens <To href="/team" />, goes to <b>Admin keys</b> and adds one key: Touch ID, a YubiKey or a Ledger.</li>
            <li>One Admin chooses <b>Hand signing to these keys</b>, and another confirms it.</li>
            <li>Two Admins choose <b>Review and sign</b> and sign what is waiting: who the Admins are, the rules and every allowed address.</li>
          </Steps>
          <p>
            It is done when Admin keys says <b>The wallet server cannot sign them</b>. From then on,
            two Admins sign each change on the approver page. If someone loses their key, they choose <b>Replace
            my key</b> and the other two sign that.
          </p>
        </Section>

        <Section id="fund">
          <Steps who="anyone who can sign in">
            <li>Open <To href="/funding" /> and find the network you are sending from.</li>
            <li>Choose <b>Copy address</b>. Check the first and last characters after you paste it.</li>
            <li>Send a small amount first.</li>
            <li>Wait for <b>Received</b> next to the balance before you send the rest.</li>
          </Steps>
          <p>Send only the tokens listed for that network. Anything else may not be recoverable.</p>
        </Section>

        <Section id="propose">
          <Steps who="Proposer">
            <li>Tell your Approvers the amount and recipient, so they can check it.</li>
            <li>Open <To href="/transfers" /> and choose <b>New transfer</b>.</li>
            <li>Pick the wallet, recipient and token. Enter a reference, the amount and the highest network fee you accept.</li>
            <li>Choose <b>Review transfer</b>, check every line, then choose <b>Create transfer</b>.</li>
          </Steps>
          <p>
            Nothing has been signed or sent yet. You cannot edit a transfer after you create it, but
            you can cancel it until it is submitted.
          </p>
        </Section>

        <Section id="approve">
          <p><b>The first time,</b> add your approval keys:</p>
          <Steps who="Approver">
            <li>Open <To href="/approvals" />, name your key and choose <b>Add approval key</b>. A passkey, YubiKey or Ledger works.</li>
            <li>Add a second one on a different device as your backup.</li>
            <li>Two Admins confirm each key under <b>Pending changes</b>. It then shows <b>Ready</b>.</li>
          </Steps>
          <p><b>For each transfer,</b> it is one tap:</p>
          <Steps who="Approver">
            <li>Open <To href="/approvals" /> and choose <b>Approve</b>. The approver page opens.</li>
            <li>Check the amount, recipient and network against what the Proposer told you.</li>
            <li>Choose <b>Approve with</b> your key and confirm on the device.</li>
          </Steps>
          <p>
            If anything looks wrong, close the page and do not approve. You cannot approve a transfer
            you created. An install with no approval keys yet asks for its approver passphrase instead.
            {approverOrigin && (
              <>
                {" "}
                For this install, that page is <ExternalLink href={approverOrigin}>{approverOrigin}</ExternalLink>.
              </>
            )}
          </p>
        </Section>

        <Section id="submit">
          <Steps who="Proposer">
            <li>On Ethereum, Solana and Singularity networks, do nothing: the transfer sends itself once it has every approval. It can be approved for 24 hours.</li>
            <li>On Bitcoin and XRP, choose <b>Submit transfer</b> within a couple of minutes of creating it.</li>
            <li>It is finished when the status reads <b>Finalized successfully</b>.</li>
          </Steps>
          <p>
            Never send a second transfer because the first looks slow. Follow the first one until it
            is final or has clearly failed.
          </p>
        </Section>

        <Section id="problems">
          <dl className="divide-y">
            {problems.map(([problem, fix]) => (
              <div key={problem} className="py-4 first:pt-0">
                <dt className="font-medium">{problem}</dt>
                <dd className="mt-1 text-muted-foreground">{fix}</dd>
              </div>
            ))}
          </dl>
        </Section>

        <Section id="screens">
          <p>You may not see all of these. The menu hides a few that your role cannot use.</p>
          <dl className="divide-y">
            {screens.map((s) => (
              <div key={s.href} className="grid gap-1 py-3 sm:grid-cols-[11rem_1fr]">
                <dt><To href={s.href} /></dt>
                <dd className="text-muted-foreground">{s.about}</dd>
              </div>
            ))}
          </dl>
        </Section>

        <Section id="words">
          <dl className="divide-y">
            {words.map(([word, meaning]) => (
              <div key={word} className="grid gap-1 py-3 sm:grid-cols-[11rem_1fr]">
                <dt className="font-medium">{word}</dt>
                <dd className="text-muted-foreground">{meaning}</dd>
              </div>
            ))}
          </dl>
        </Section>
      </article>
    </div>
  );
}
