/**
 * The words the screen has for the server's vocabulary. Each set is compared
 * with `tests/contracts/task-schedules.json`, which a backend test pins to the
 * beat schedule and the judgement, so a new entry, state or skip reason without
 * a sentence fails here.
 */
import { describe, expect, it } from "vitest";

import contract from "../../../../../../../tests/contracts/task-schedules.json";
import {
  BEAT_STATES,
  LATE_CAUSES,
  RUN_OUTCOMES,
  TASK_STATES,
} from "@/features/admin/tasks/api";
import en from "@/locales/en/admin.json";
import ko from "@/locales/ko/admin.json";

const REASONS = [
  ...contract.skipped_off,
  ...contract.skipped_normal,
  ...contract.skipped_attention,
];

describe.each([
  ["en", en.admin.tasks],
  ["ko", ko.admin.tasks],
])("scheduled task words (%s)", (_language, words) => {
  it("describes every schedule entry", () => {
    expect(Object.keys(words.entry).sort()).toEqual([...contract.schedules].sort());
    for (const sentence of Object.values(words.entry)) expect(sentence).not.toBe("");
  });

  it("names every state, outcome and late cause", () => {
    expect(Object.keys(words.state).sort()).toEqual([...contract.states].sort());
    expect(Object.keys(words.outcome).sort()).toEqual([...contract.run_outcomes].sort());
    expect(Object.keys(words.action.late).sort()).toEqual([...contract.late_causes].sort());
    for (const state of contract.states.filter((value) => value !== "late")) {
      expect(words.action).toHaveProperty(state);
    }
  });

  it("has a line for every state of the scheduler", () => {
    for (const state of contract.beat_states) expect(words.beat).toHaveProperty(state);
  });

  it("words a state that needs a look differently", () => {
    for (const state of ["skipped", "running"] as const) {
      expect(words.state_attention[state]).not.toBe(words.state[state]);
    }
  });

  it("has a sentence for every skip reason", () => {
    expect(Object.keys(words.reason)).toEqual(
      expect.arrayContaining([...REASONS, "unexpected", "other"]),
    );
  });
});

it("types the same vocabulary as the contract", () => {
  expect([...TASK_STATES].sort()).toEqual([...contract.states].sort());
  expect([...BEAT_STATES].sort()).toEqual([...contract.beat_states].sort());
  expect([...LATE_CAUSES].sort()).toEqual([...contract.late_causes].sort());
  expect([...RUN_OUTCOMES].sort()).toEqual([...contract.run_outcomes].sort());
});
