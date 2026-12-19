// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
/** Create a service, or edit one (the owner group is fixed once made). */
import { Select } from "@primer/react";
import { useState, type FormEvent } from "react";
import { useTranslation } from "react-i18next";

import { Button } from "@/components/primer/Button";
import { Input } from "@/components/primer/Input";
import { Label } from "@/components/primer/Label";
import { Notice } from "@/components/primer/Notice";
import { PrimerDialog } from "@/components/primer/PrimerDialog";
import { Textarea } from "@/components/primer/Textarea";
import { TeamCombobox } from "@/features/projects/components/TeamCombobox";
import { useAuthStore } from "@/stores/authStore";

import {
  useApprovalOn,
  useCreateService,
  useUpdateService,
  type Service,
} from "./api";
import { serviceErrorMessage, serviceErrorToken } from "./errors";
import {
  DATA_CLASSIFICATIONS,
  ENVIRONMENTS,
  EXPOSURES,
  type DataClassification,
  type Environment,
  type Exposure,
} from "./vocabulary";

export function ServiceFormDialog({
  service,
  onClose,
  onSaved,
}: {
  /** Null to create. */
  service: Service | null;
  onClose: () => void;
  onSaved: (saved: Service) => void;
}) {
  const { t } = useTranslation("services");
  const user = useAuthStore((s) => s.user);
  const teams = (user?.teams ?? []).filter(
    (team) => user?.isSuperuser || team.role === "group_admin",
  );
  const [owner, setOwner] = useState<{ id: string; name: string } | null>(
    teams.length === 1 ? { id: teams[0].id, name: teams[0].name } : null,
  );
  const [name, setName] = useState(service?.name ?? "");
  const [ownerTeam, setOwnerTeam] = useState(service?.owner_team ?? "");
  const [exposure, setExposure] = useState<Exposure>(service?.exposure ?? "unknown");
  const [environment, setEnvironment] = useState<Environment>(
    service?.environment ?? "unknown",
  );
  const [classification, setClassification] = useState<DataClassification>(
    service?.data_classification ?? "unknown",
  );
  const create = useCreateService();
  const update = useUpdateService(service?.id ?? "");
  /** Set when the last save opened a change request instead of saving. */
  const [requested, setRequested] = useState(false);
  const [justification, setJustification] = useState("");
  const approvalOn = useApprovalOn(service?.organization_id).data === true;
  const mutation = service ? update : create;
  const call = service ? "update" : "create";
  const canSubmit = name.trim() !== "" && (service !== null || owner !== null);

  function submit(event: FormEvent) {
    event.preventDefault();
    if (!canSubmit) return;
    const input = {
      name: name.trim(),
      owner_team: ownerTeam.trim() || null,
      exposure,
      environment,
      data_classification: classification,
    };
    setRequested(false);
    if (service) {
      const reason = justification.trim();
      const body = approvalOn && reason ? { ...input, justification: reason } : input;
      update.mutate(body, {
        onSuccess: (result) => {
          // A change request: nothing was saved, so the form keeps the
          // values the person chose and stays open to say so.
          if (result.outcome === "requested") setRequested(true);
          else onSaved(result.service);
        },
      });
    } else if (owner) create.mutate({ ...input, owner_group_id: owner.id }, { onSuccess: onSaved });
  }

  return (
    <PrimerDialog
      open
      onOpenChange={(open) => !open && onClose()}
      title={t(service ? "form.edit_title" : "form.create_title")}
      testId="service-form-dialog"
    >
      <form className="space-y-3" onSubmit={submit} data-testid="service-form">
        {service ? null : (
          <div className="space-y-1">
            <Label htmlFor="service-owner">{t("field.owner_group")}</Label>
            <div>
              <TeamCombobox
                triggerId="service-owner"
                teams={teams}
                selected={owner}
                onSelect={setOwner}
                placeholder={t("form.owner_placeholder")}
              />
            </div>
            <p className="text-xs text-muted-foreground">{t("form.owner_help")}</p>
          </div>
        )}
        <div className="space-y-1">
          <Label htmlFor="service-name">{t("field.name")}</Label>
          <Input
            id="service-name"
            data-testid="service-form-name"
            value={name}
            maxLength={255}
            required
            onChange={(e) => setName(e.target.value)}
          />
        </div>
        <div className="space-y-1">
          <Label htmlFor="service-owner-team">{t("field.owner_team")}</Label>
          <Input
            id="service-owner-team"
            data-testid="service-form-owner-team"
            value={ownerTeam}
            maxLength={255}
            onChange={(e) => setOwnerTeam(e.target.value)}
          />
        </div>
        <div className="grid gap-3 sm:grid-cols-3">
          <div className="space-y-1">
            <Label htmlFor="service-exposure">{t("field.exposure")}</Label>
            <Select
              id="service-exposure"
              data-testid="service-form-exposure"
              value={exposure}
              onChange={(e) => setExposure(e.target.value as Exposure)}
            >
              {EXPOSURES.map((value) => (
                <Select.Option key={value} value={value}>
                  {t(`exposure.${value}`)}
                </Select.Option>
              ))}
            </Select>
          </div>
          <div className="space-y-1">
            <Label htmlFor="service-environment">{t("field.environment")}</Label>
            <Select
              id="service-environment"
              data-testid="service-form-environment"
              value={environment}
              onChange={(e) => setEnvironment(e.target.value as Environment)}
            >
              {ENVIRONMENTS.map((value) => (
                <Select.Option key={value} value={value}>
                  {t(`environment.${value}`)}
                </Select.Option>
              ))}
            </Select>
          </div>
          <div className="space-y-1">
            <Label htmlFor="service-classification">
              {t("field.data_classification")}
            </Label>
            <Select
              id="service-classification"
              data-testid="service-form-classification"
              value={classification}
              onChange={(e) =>
                setClassification(e.target.value as DataClassification)
              }
            >
              {DATA_CLASSIFICATIONS.map((value) => (
                <Select.Option key={value} value={value}>
                  {t(`classification.${value}`)}
                </Select.Option>
              ))}
            </Select>
          </div>
        </div>
        {service && approvalOn ? (
          <div className="space-y-1">
            <Label htmlFor="service-justification">{t("form.justification")}</Label>
            <Textarea
              id="service-justification"
              data-testid="service-form-justification"
              value={justification}
              maxLength={2000}
              rows={2}
              onChange={(e) => setJustification(e.target.value)}
            />
            <p className="text-xs text-muted-foreground">{t("form.justification_help")}</p>
          </div>
        ) : null}
        {requested && !mutation.isError ? (
          <Notice tone="info" data-testid="service-form-requested">
            {t("form.requested")}
          </Notice>
        ) : null}
        {mutation.isError ? (
          <Notice
            tone="error"
            data-testid="service-form-error"
            data-error={serviceErrorToken(mutation.error, call) ?? "other"}
          >
            {serviceErrorMessage(mutation.error, t, call)}
          </Notice>
        ) : null}
        <div className="flex justify-end gap-2">
          <Button type="button" variant="outline" onClick={onClose}>
            {t("form.cancel")}
          </Button>
          <Button
            type="submit"
            disabled={!canSubmit || mutation.isPending}
            data-testid="service-form-submit"
          >
            {t(service ? "form.save" : "form.create")}
          </Button>
        </div>
      </form>
    </PrimerDialog>
  );
}
