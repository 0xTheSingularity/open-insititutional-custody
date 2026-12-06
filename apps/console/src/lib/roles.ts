/**
 * RFC 004 §3 role presets and the console capabilities each grants. Shared by
 * the server (`auth.ts` enforces them) and the browser (navigation and
 * disabled-reason text only; hiding a control is never enforcement).
 *
 * Add a capability by naming the roles that hold it here, then call
 * `requireCapability(principal, "<name>")` in the route that needs it.
 */
/** RFC 004 §3 role presets. A person can hold several; all are shown. */
export const roles = [
  "viewer",
  "treasury_operator",
  "business_approver",
  "security_admin",
  "domain_operator",
  "auditor",
] as const;
/** One of {@link roles}. */
export type Role = (typeof roles)[number];

/** Display name of each role. */
export const roleLabels: Record<Role, string> = {
  viewer: "Viewer",
  treasury_operator: "Treasury operator",
  business_approver: "Business approver",
  security_admin: "Security administrator",
  domain_operator: "Domain operator",
  auditor: "Auditor",
};

/**
 * Console capabilities. Each maps to a row of the RFC 004 §3 role table.
 * `transfer.propose` covers create, pre-dispatch cancel and the initial
 * submit of a policy-approved intent; it never approves.
 */
export const capabilities = {
  "funds.read": roles,
  "transfer.propose": ["treasury_operator"],
  "operation.refresh": ["treasury_operator", "security_admin"],
  "case.assign": ["treasury_operator", "security_admin", "domain_operator"],
  "evidence.export": roles,
  "admin.read": ["security_admin", "domain_operator", "auditor"],
  "people.manage": ["security_admin"],
  "config.request": ["security_admin"],
  "migration.manage": ["treasury_operator", "security_admin"],
  "migration.approve": ["security_admin"],
  "freshness.configure": ["security_admin"],
} as const satisfies Record<string, readonly Role[]>;
/** One console capability name, such as `transfer.propose`. */
export type Capability = keyof typeof capabilities;
