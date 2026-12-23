"use client";

import { useState } from "react";
import { ApiKeysSection, AuditSection, MembersSection, OrganizationSection, SecretsSection } from "@/components/settings-sections";
import { PageHeader, Panel, Tabs } from "@/components/ui";

const SECTIONS = {
  Organization: OrganizationSection,
  Members: MembersSection,
  "API keys": ApiKeysSection,
  Secrets: SecretsSection,
  "Audit log": AuditSection,
};
type Section = keyof typeof SECTIONS;

export default function SettingsPage() {
  const [tab, setTab] = useState<Section>("Organization");
  const Body = SECTIONS[tab];
  return (
    <>
      <PageHeader title="Settings" subtitle="Organization, members and roles, API keys, secrets and the audit log." />
      <Tabs tabs={Object.keys(SECTIONS)} active={tab} onChange={(t) => setTab(t as Section)} />
      <Panel>
        <Body />
      </Panel>
    </>
  );
}
