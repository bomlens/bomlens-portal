// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
/**
 * Pick one user, project or team by name for a filter that keeps its id in the
 * URL. The server does the searching; one page is shown and says when it is cut
 * short.
 */
import { CheckIcon } from "@primer/octicons-react";
import { useQuery } from "@tanstack/react-query";
import { useEffect, useState } from "react";

import { PaletteEmpty, PaletteItem } from "@/components/primer/CommandPalette";
import { ComboboxPopover } from "@/components/primer/ComboboxPopover";
import { cn } from "@/lib/utils";

export const PICKER_PAGE_SIZE = 20;

export interface PickerOption {
  id: string;
  label: string;
  detail?: string;
}

export interface PickerResult {
  items: PickerOption[];
  total: number;
}

export interface NamePickerProps {
  /** Names the list in query keys and test ids. */
  kind: "user" | "project" | "team";
  selectedId: string;
  onSelect: (id: string) => void;
  triggerId: string;
  search: (term: string) => Promise<PickerResult>;
  /** The name of an id that came from the URL. */
  lookup: (id: string) => Promise<string>;
  words: {
    all: string;
    search: string;
    loading: string;
    empty: string;
    failed: string;
    truncated: string;
  };
}

export function NamePicker({
  kind,
  selectedId,
  onSelect,
  triggerId,
  search,
  lookup,
  words,
}: NamePickerProps) {
  const [open, setOpen] = useState(false);
  const [input, setInput] = useState("");
  const [term, setTerm] = useState("");
  useEffect(() => {
    const timer = setTimeout(() => setTerm(input.trim()), 300);
    return () => clearTimeout(timer);
  }, [input]);

  const list = useQuery({
    queryKey: ["admin", "report-downloads", "picker", kind, term],
    queryFn: () => search(term),
    enabled: open,
    staleTime: 30_000,
  });
  const selected = useQuery({
    queryKey: ["admin", "report-downloads", "picked", kind, selectedId],
    queryFn: () => lookup(selectedId),
    enabled: selectedId !== "",
    staleTime: 30_000,
  });
  const items = list.data?.items ?? [];
  const testId = `admin-downloads-${kind}`;

  function handleOpenChange(next: boolean): void {
    setOpen(next);
    if (!next) {
      setInput("");
      setTerm("");
    }
  }

  function pick(id: string): void {
    onSelect(id);
    handleOpenChange(false);
  }

  return (
    <ComboboxPopover
      open={open}
      onOpenChange={handleOpenChange}
      triggerId={triggerId}
      triggerTestId={testId}
      triggerClassName="w-52"
      triggerProps={{ "data-selected-id": selectedId }}
      triggerLabel={
        <span className={cn(selectedId ? null : "text-muted-foreground")}>
          {selectedId ? (selected.data ?? selectedId) : words.all}
        </span>
      }
      searchValue={input}
      onSearchChange={setInput}
      searchPlaceholder={words.search}
      searchAriaLabel={words.search}
      searchTestId={`${testId}-search`}
      listTestId={`${testId}-list`}
    >
      {selectedId ? (
        <PaletteItem value="__all__" data-testid={`${testId}-clear`} onSelect={() => pick("")}>
          <span className="ml-6 truncate">{words.all}</span>
        </PaletteItem>
      ) : null}
      {list.isError ? (
        <div role="alert" className="py-6 text-center text-sm text-destructive">
          {words.failed}
        </div>
      ) : list.data == null ? (
        <div role="status" className="py-6 text-center text-sm text-muted-foreground">
          {words.loading}
        </div>
      ) : items.length === 0 ? (
        <PaletteEmpty>{words.empty}</PaletteEmpty>
      ) : (
        <>
          {items.map((option) => (
            <PaletteItem
              key={option.id}
              value={option.id}
              data-testid={`${testId}-option`}
              onSelect={() => pick(option.id)}
            >
              <CheckIcon
                className={cn(
                  "mr-2 shrink-0",
                  selectedId === option.id ? "opacity-100" : "opacity-0",
                )}
              />
              <span className="flex min-w-0 flex-col">
                <span className="truncate">{option.label}</span>
                {option.detail ? (
                  <span className="truncate font-mono text-xs text-muted-foreground">
                    {option.detail}
                  </span>
                ) : null}
              </span>
            </PaletteItem>
          ))}
          {list.data.total > items.length ? (
            <div className="px-2 py-1.5 text-xs text-muted-foreground">{words.truncated}</div>
          ) : null}
        </>
      )}
    </ComboboxPopover>
  );
}
