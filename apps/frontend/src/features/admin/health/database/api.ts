// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
/**
 * Database diagnostics: `GET /v1/admin/database`.
 *
 * Mirrors `apps/backend/schemas/database_diagnostics.py`. A `null` section
 * could not be read; a `null` field or list inside a section is something the
 * portal's database account is not allowed to see.
 *
 * Nothing refreshes on its own: the reader compares two readings by pressing
 * Refresh, and rows that move under the cursor would get in the way.
 */
import { useQuery, type UseQueryResult } from "@tanstack/react-query";

import { api } from "@/lib/api";

export interface DatabaseConnections {
  running: number | null;
  idle: number | null;
  idle_in_transaction: number | null;
  hidden: number;
  this_database: number;
  other_databases: number;
  max_connections: number;
  reserved: number;
  activity_tracking: boolean;
}

export interface DatabaseLongTransaction {
  pid: number;
  state: string;
  transaction_seconds: number;
  statement_seconds: number | null;
  wait_type: string | null;
  portal_account: boolean;
}

export interface DatabaseLongTransactions {
  threshold_seconds: number;
  items: DatabaseLongTransaction[] | null;
  hidden_open_transactions: number;
  activity_tracking: boolean;
}

export interface DatabaseLockWait {
  waiting_pid: number;
  blocking_pid: number;
  table: string | null;
  lock_type: string;
  lock_mode: string;
  waited_seconds: number | null;
}

export interface DatabaseTableRow {
  name: string;
  total_bytes: number;
  index_bytes: number;
  estimated_rows: number | null;
  dead_rows: number | null;
  last_autovacuum: string | null;
  last_analyze: string | null;
}

export interface DatabaseDiagnostics {
  read_at: string;
  connections: DatabaseConnections | null;
  long_transactions: DatabaseLongTransactions | null;
  lock_waits: { items: DatabaseLockWait[] } | null;
  tables: { items: DatabaseTableRow[] } | null;
}

export async function getDatabaseDiagnostics(): Promise<DatabaseDiagnostics> {
  const { data } = await api.get<DatabaseDiagnostics>("/v1/admin/database");
  return data;
}

export function useDatabaseDiagnostics(options: {
  enabled: boolean;
}): UseQueryResult<DatabaseDiagnostics, Error> {
  return useQuery({
    queryKey: ["admin", "database"] as const,
    queryFn: getDatabaseDiagnostics,
    enabled: options.enabled,
    refetchOnWindowFocus: false,
    refetchOnReconnect: false,
  });
}
