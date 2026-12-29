import type {
  FailureCounts,
  SignInFailures,
} from "@/features/admin/sign-in-failures/api";

export function counts(values: Partial<FailureCounts> = {}): FailureCounts {
  const each = {
    wrong_password: 0,
    wrong_code: 0,
    account_paused: 0,
    rate_limited: 0,
    ...values,
  };
  return {
    ...each,
    total: each.wrong_password + each.wrong_code + each.account_paused + each.rate_limited,
  };
}

/** One client address and one account, with something in every other line. */
export function report(values: Partial<SignInFailures> = {}): SignInFailures {
  return {
    generated_at: "2026-03-04T10:20:00Z",
    days: 7,
    period: "day",
    window_start: "2026-03-03T00:00:00Z",
    retention_days: 90,
    totals: counts({ wrong_password: 1200, wrong_code: 3, account_paused: 4, rate_limited: 50 }),
    unknown_account: 1100,
    unresolved_account: 12,
    periods: [
      { start: "2026-03-03T00:00:00Z", ...counts() },
      {
        start: "2026-03-04T00:00:00Z",
        ...counts({ wrong_password: 1200, wrong_code: 3, account_paused: 4, rate_limited: 50 }),
      },
    ],
    addresses: [{ address: "203.0.113.7", ...counts({ wrong_password: 900, rate_limited: 50 }) }],
    address_count: 31,
    other_addresses: 27,
    accounts: [
      {
        user_id: "00000000-0000-4000-8000-000000000001",
        email: "first+last@example.com",
        full_name: "First Last",
        is_active: false,
        ...counts({ wrong_password: 80, wrong_code: 3, account_paused: 4 }),
      },
    ],
    account_count: 1,
    other_accounts: 8,
    ...values,
  };
}

export const EMPTY = report({
  totals: counts(),
  unknown_account: 0,
  unresolved_account: 0,
  periods: [{ start: "2026-03-04T00:00:00Z", ...counts() }],
  addresses: [],
  address_count: 0,
  other_addresses: 0,
  accounts: [],
  account_count: 0,
  other_accounts: 0,
});
