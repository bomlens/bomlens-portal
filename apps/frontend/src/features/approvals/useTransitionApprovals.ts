// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
/**
 * Queries and mutations for transition approvals.
 *
 * Deciding invalidates the finding as well as the queue. The decision moves
 * the finding, so a queue that refreshed alone would leave the vulnerability
 * screen showing the old status until something else happened to refetch it,
 * and the approver would reasonably read that as the approval not working.
 */
import {
  keepPreviousData,
  useIsMutating,
  useMutation,
  useQuery,
  useQueryClient,
} from "@tanstack/react-query";

import {
  type RequestTransitionBody,
  type TransitionApprovalListOut,
  type TransitionApprovalOut,
  decideTransition,
  listPendingTransitions,
  requestTransition,
} from "@/lib/transitionApprovalsApi";

import { QUEUE_PAGE_SIZE } from "./useQueuePage";

const DECIDE_KEY = ["transition-approvals", "decide"] as const;

/** Every page of the queue; a page's own key adds its number. */
export function pendingTransitionsQueryKey() {
  return ["transition-approvals", "pending"] as const;
}

export function usePendingTransitions(page: number) {
  return useQuery<TransitionApprovalListOut, Error>({
    queryKey: [...pendingTransitionsQueryKey(), page],
    queryFn: () => listPendingTransitions({ page, page_size: QUEUE_PAGE_SIZE }),
    placeholderData: keepPreviousData,
  });
}

/** Whether a decision on some row is on its way. */
export function useDecidingTransition(): boolean {
  return useIsMutating({ mutationKey: DECIDE_KEY }) > 0;
}

export function useRequestTransition() {
  const queryClient = useQueryClient();
  return useMutation<TransitionApprovalOut, Error, RequestTransitionBody>({
    mutationFn: (body) => requestTransition(body),
    onSuccess: () => {
      void queryClient.invalidateQueries({ queryKey: pendingTransitionsQueryKey() });
    },
  });
}

export function useDecideTransition() {
  const queryClient = useQueryClient();
  return useMutation<
    TransitionApprovalOut,
    Error,
    { approvalId: string; approve: boolean; note?: string | null }
  >({
    mutationKey: DECIDE_KEY,
    mutationFn: ({ approvalId, approve, note }) =>
      decideTransition(approvalId, { approve, note }),
    // After a refusal too: somebody else may have decided the request, and
    // then its row has to go.
    onSettled: () => {
      void queryClient.invalidateQueries({ queryKey: pendingTransitionsQueryKey() });
      // The finding moved on approval, so its caches are stale too. Invalidated
      // on a rejection as well: cheap, and it keeps the two paths identical
      // rather than making the refresh depend on the outcome.
      // A request on a vulnerability names the identity row (stage 2b-17):
      // one identity row stands behind a snapshot row on every scan that saw
      // the package, so every open vulnerability drawer may show it.
      void queryClient.invalidateQueries({ queryKey: ["vulnerability_findings"] });
      void queryClient.invalidateQueries({ queryKey: ["projects"] });
      // The findings view of the project (its keys start with
      // "security-checks") and a group's exceptions read what the decision
      // changed.
      void queryClient.invalidateQueries({ queryKey: ["security-checks"] });
      void queryClient.invalidateQueries({ queryKey: ["groups"] });
    },
  });
}
