import React from "react";
import { AppProvider, useApp } from "./state/AppContext";
import { AppShell } from "./components/AppShell";
import { AuthPage } from "./pages/AuthPage";
import { ActivityPage, NotificationsPage, OverviewPage, ProjectsPage } from "./pages/WorkspacePages";
import { ProgramsPage } from "./pages/ProgramsPage";
import { AssetInventoryPage, ReconnaissancePage } from "./pages/ReconAssetsPages";
import {
  FindingsPage,
  ResearchGraphPage,
  ResearchMemoryPage,
  VulnerabilityResearchPage,
} from "./pages/ResearchPages";
import { WorkflowStudioPage } from "./pages/WorkflowStudioPage";
import {
  ExecutionsPage,
  SchedulesPage,
  ToolCataloguePage,
  WorkflowLibraryPage,
} from "./pages/AutomationPages";
import {
  AiAgentsPage,
  CrossToolCorrelationPage,
  FindingFingerprintsPage,
  ResearchPlannerPage,
} from "./pages/IntelligencePages";
import {
  AuditLogsPage,
  EvidenceVaultPage,
  ReportsPage,
  SubmissionTrackingPage,
} from "./pages/ManagementPages";
import {
  CredentialsPage,
  DocumentationPage,
  ModelProvidersPage,
  SettingsPage,
  SystemHealthPage,
  UsersRolesPage,
  WorkerManagementPage,
} from "./pages/SystemPages";

function RouteView() {
  const { activeRoute } = useApp();

  switch (activeRoute) {
    case "/overview":
      return <OverviewPage />;
    case "/projects":
      return <ProjectsPage />;
    case "/programs":
      return <ProgramsPage />;
    case "/activity":
      return <ActivityPage />;
    case "/notifications":
      return <NotificationsPage />;
    case "/assets":
      return <AssetInventoryPage />;
    case "/recon":
      return <ReconnaissancePage />;
    case "/vuln-research":
      return <VulnerabilityResearchPage />;
    case "/findings":
      return <FindingsPage />;
    case "/graph":
      return <ResearchGraphPage />;
    case "/memory":
      return <ResearchMemoryPage />;
    case "/studio":
      return <WorkflowStudioPage />;
    case "/library":
      return <WorkflowLibraryPage />;
    case "/executions":
      return <ExecutionsPage />;
    case "/schedules":
      return <SchedulesPage />;
    case "/integrations":
      return <ToolCataloguePage filterIntegrationOnly />;
    case "/tools":
      return <ToolCataloguePage />;
    case "/agents":
      return <AiAgentsPage />;
    case "/planner":
      return <ResearchPlannerPage />;
    case "/correlation":
      return <CrossToolCorrelationPage />;
    case "/fingerprints":
      return <FindingFingerprintsPage />;
    case "/knowledge":
      return <ResearchMemoryPage knowledgeBaseOnly />;
    case "/evidence":
      return <EvidenceVaultPage />;
    case "/reports":
      return <ReportsPage />;
    case "/submissions":
      return <SubmissionTrackingPage />;
    case "/audit-logs":
      return <AuditLogsPage />;
    case "/users-roles":
      return <UsersRolesPage />;
    case "/credentials":
      return <CredentialsPage />;
    case "/providers":
      return <ModelProvidersPage />;
    case "/workers":
      return <WorkerManagementPage />;
    case "/settings":
      return <SettingsPage />;
    case "/health":
      return <SystemHealthPage />;
    case "/docs":
      return <DocumentationPage />;
    default:
      return <OverviewPage />;
  }
}

function AppContent() {
  const { user, authLoading } = useApp();
  if (authLoading) {
    return (
      <div style={{ minHeight: "100vh", display: "flex", alignItems: "center", justifyContent: "center", color: "var(--text-secondary)" }}>
        Initializing FLAW workspace...
      </div>
    );
  }
  if (!user) {
    return <AuthPage />;
  }
  return (
    <AppShell>
      <RouteView />
    </AppShell>
  );
}

export default function App() {
  return (
    <AppProvider>
      <AppContent />
    </AppProvider>
  );
}
