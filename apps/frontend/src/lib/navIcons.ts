// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
/**
 * One icon per destination, shared by the sidebar and the ⌘K palette so a
 * place looks the same wherever it is listed.
 */
import {
  ArchiveIcon,
  BellIcon,
  ClockIcon,
  ChecklistIcon,
  DatabaseIcon,
  FileDirectoryIcon,
  GraphIcon,
  InboxIcon,
  InfoIcon,
  KeyIcon,
  LawIcon,
  OrganizationIcon,
  PackageIcon,
  PeopleIcon,
  PlugIcon,
  PulseIcon,
  ServerIcon,
  ShieldCheckIcon,
  TasklistIcon,
  WebhookIcon,
  WorkflowIcon,
  NoteIcon,
  type Icon,
} from "@primer/octicons-react";

export const NAV_ICON: Record<string, Icon> = {
  "/": GraphIcon,
  "/components": PackageIcon,
  "/projects": FileDirectoryIcon,
  "/devsecops": ShieldCheckIcon,
  "/services": ServerIcon,
  "/groups": OrganizationIcon,
  "/scans": WorkflowIcon,
  "/approvals": ChecklistIcon,
  "/intake": InboxIcon,
  "/policies": LawIcon,
  "/integrations": KeyIcon,
  "/notifications": BellIcon,
  "/about": InfoIcon,
  "/admin/users": PeopleIcon,
  "/admin/teams": OrganizationIcon,
  "/admin/scans": TasklistIcon,
  "/admin/tasks": ClockIcon,
  "/admin/connections": PlugIcon,
  "/admin/disk": DatabaseIcon,
  "/admin/usage": GraphIcon,
  "/admin/audit": NoteIcon,
  "/admin/webhooks": WebhookIcon,
  "/admin/backup": ArchiveIcon,
  "/admin/health": PulseIcon,
};
