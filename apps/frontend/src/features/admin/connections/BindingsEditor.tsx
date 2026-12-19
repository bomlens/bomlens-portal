// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
/** The groups a connection serves, each with its namespace limit. */
import { TrashIcon } from "@primer/octicons-react";
import { useTranslation } from "react-i18next";

import { IconButton } from "@/components/primer/IconButton";
import { Label } from "@/components/primer/Label";
import { Textarea } from "@/components/primer/Textarea";
import { TeamCombobox } from "@/features/projects/components/TeamCombobox";
import { useAuthStore } from "@/stores/authStore";

import { useGroupNames, type BindingDraft } from "./bindings";

export function BindingsEditor({
  value,
  onChange,
}: {
  value: BindingDraft[];
  onChange: (next: BindingDraft[]) => void;
}) {
  const { t } = useTranslation("admin");
  const teams = useAuthStore((s) => s.user?.teams) ?? [];
  const names = useGroupNames(value.filter((d) => !d.name).map((d) => d.group_id));

  return (
    <fieldset className="space-y-2" data-testid="connection-bindings">
      <legend className="text-sm font-semibold">{t("admin.connections.form.groups")}</legend>
      <p className="text-xs text-muted-foreground">
        {t("admin.connections.form.groups_help")}
      </p>
      {value.map((draft) => {
        const name = draft.name || names.get(draft.group_id) || draft.group_id;
        const id = `connection-namespaces-${draft.group_id}`;
        return (
          <div
            key={draft.group_id}
            className="space-y-1 rounded-md border p-2"
            data-testid="connection-binding"
            data-group-id={draft.group_id}
          >
            <div className="flex items-center justify-between gap-2">
              <span className="truncate text-sm">{name}</span>
              <IconButton
                icon={TrashIcon}
                variant="invisible"
                aria-label={t("admin.connections.form.remove_group", { name })}
                data-testid="connection-binding-remove"
                onClick={() =>
                  onChange(value.filter((d) => d.group_id !== draft.group_id))
                }
              />
            </div>
            <Label htmlFor={id} className="text-xs">
              {t("admin.connections.form.namespaces")}
            </Label>
            <Textarea
              id={id}
              data-testid="connection-binding-namespaces"
              value={draft.namespaces}
              rows={2}
              placeholder={t("admin.connections.form.namespaces_placeholder")}
              onChange={(e) =>
                onChange(
                  value.map((d) =>
                    d.group_id === draft.group_id
                      ? { ...d, namespaces: e.target.value }
                      : d,
                  ),
                )
              }
            />
          </div>
        );
      })}
      <TeamCombobox
        teams={teams}
        selected={null}
        onSelect={(group) => {
          if (value.some((d) => d.group_id === group.id)) return;
          onChange([...value, { group_id: group.id, name: group.name, namespaces: "" }]);
        }}
        placeholder={t("admin.connections.form.add_group")}
      />
    </fieldset>
  );
}

