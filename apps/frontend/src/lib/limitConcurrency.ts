// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
/**
 * At most `max` tasks at a time; the rest wait in order. For a screen that
 * would otherwise send one request per row at once.
 *
 * A task still waiting when its `signal` aborts is dropped from the queue.
 */
export function createLimiter(max: number) {
  let running = 0;
  const waiting: (() => void)[] = [];

  function release() {
    running -= 1;
    waiting.shift()?.();
  }

  return async function limit<T>(task: () => Promise<T>, signal?: AbortSignal): Promise<T> {
    if (running >= max) {
      await new Promise<void>((resolve, reject) => {
        const start = () => {
          signal?.removeEventListener("abort", abort);
          resolve();
        };
        const abort = () => {
          waiting.splice(waiting.indexOf(start), 1);
          reject(new DOMException("aborted", "AbortError"));
        };
        waiting.push(start);
        signal?.addEventListener("abort", abort, { once: true });
      });
    } else {
      signal?.throwIfAborted();
    }
    running += 1;
    try {
      return await task();
    } finally {
      release();
    }
  };
}
