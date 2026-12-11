import { notFound } from "next/navigation";
import Console from "../../console";
import { sampleTreasury } from "@/lib/sample-treasury";

/**
 * Operator sections (`/vaults[/<id>[/policy]]`, `/approvals`, `/destinations`,
 * `/operations`, `/activity`, `/search`, `/cases/<ref>`, `/tokens[/add]`,
 * `/administration[/<tab>]`, `/team[/pending]`, `/audit`). Validates the section and detail segment,
 * including that a sample id exists in demo mode, and answers 404 otherwise;
 * the client {@link Console} renders the rest.
 */
export default async function OperatorPage({
  params,
}: {
  params: Promise<{ section: string; detail?: string[] }>;
}) {
  const { section, detail = [] } = await params;
  const [id, sub] = detail;
  const sample = process.env.OIC_CONSOLE_DEMO === "1";
  const valid =
    (section === "vaults" &&
      !sample &&
      detail.length === 2 &&
      sub === "policy" &&
      /^[A-Za-z0-9_-]{1,128}$/.test(id)) ||
    (detail.length <= 1 &&
      ((section === "vaults" &&
        (!id ||
          (sample
            ? sampleTreasury.holdings.some((item) => item.id === id)
            : /^[A-Za-z0-9_-]{1,128}$/.test(id)))) ||
        ([
          "approvals",
          "destinations",
          "operations",
          "activity",
          "search",
          "funding",
        ].includes(section) &&
          !id) ||
        (section === "cases" &&
          !sample &&
          Boolean(id) &&
          /^(case|operation|index)(:|%3A)[\x21-\x7e]{1,170}$/.test(id)) ||
        (section === "cases" &&
          sample &&
          sampleTreasury.transfers.some(
            (item) =>
              item.id === id &&
              (item.state === "SubmissionUnknown" ||
                (item.state === "FinalizedSuccess" &&
                  item.reconciliation === "pending")),
          )) ||
        (section === "tokens" && !sample && (!id || id === "add")) ||
        (section === "team" && (!id || id === "pending")) ||
        (section === "audit" && !id) ||
        (section === "administration" &&
          (!id ||
            [
              "people",
              "policies",
              "signers",
              "recovery",
              "integrations",
              "migration",
              "freshness",
              "audit",
            ].includes(id)))));
  if (!valid) notFound();
  return <Console />;
}
