import React, { useState, useEffect, useRef, useMemo, useCallback, lazy, Suspense } from "react";
import {
  LineChart,
  Line,
  BarChart,
  Bar,
  PieChart,
  Pie,
  Cell,
  XAxis,
  YAxis,
  Tooltip,
  ResponsiveContainer,
  CartesianGrid,
  Legend,
} from "recharts";
import ShenMark from "./ShenMark";
import "./style.css";

const ThreatIntelligenceView = lazy(() => import("./components/ThreatIntelligenceView"));
const AttackGraphView = lazy(() => import("./components/AttackGraphView"));

// Use VITE_API_BASE_URL in production (Vercel -> Render) and relative path via Vite proxy in local dev
const API_BASE = (import.meta.env.VITE_API_BASE_URL || "").trim().replace(/\/+$/, "");

// Normalize a configured WebSocket or HTTP base URL to always target /ws/simulation
// with the proper ws:/wss: scheme (prevents connecting to "/" and hitting HTTP 403).
const WS_SIMULATION_PATH = "/ws/simulation";
function normalizeSimulationWsUrl(rawUrl: string): string {
  const trimmed = rawUrl.trim().replace(/\/+$/, "");
  if (!trimmed) return "";

  let normalized = trimmed
    .replace(/^https:\/\//i, "wss://")
    .replace(/^http:\/\//i, "ws://");

  if (typeof window !== "undefined" && window.location.protocol === "https:" && normalized.startsWith("ws://")) {
    normalized = `wss://${normalized.slice("ws://".length)}`;
  }

  try {
    const parsed = new URL(normalized);
    const pathname = parsed.pathname.replace(/\/+$/, "");
    if (!pathname || pathname === "/") {
      parsed.pathname = WS_SIMULATION_PATH;
    } else if (!pathname.endsWith(WS_SIMULATION_PATH)) {
      parsed.pathname = `${pathname}${WS_SIMULATION_PATH}`;
    } else {
      parsed.pathname = pathname;
    }
    return parsed.toString();
  } catch {
    if (normalized.endsWith(WS_SIMULATION_PATH)) return normalized;
    return `${normalized}${WS_SIMULATION_PATH}`;
  }
}

// Use VITE_WS_BASE_URL in production (wss://.../ws/simulation), derive from API_BASE if provided,
// or fall back to same-origin /ws/simulation for local Vite dev proxy.
const WS_BASE = (() => {
  const configuredWs = (import.meta.env.VITE_WS_BASE_URL || import.meta.env.VITE_WS_URL || "").trim();
  if (configuredWs) {
    return normalizeSimulationWsUrl(configuredWs);
  }
  if (API_BASE) {
    return normalizeSimulationWsUrl(API_BASE);
  }
  if (typeof window === "undefined") return "";
  return `${window.location.protocol === "https:" ? "wss:" : "ws:"}//${window.location.host}${WS_SIMULATION_PATH}`;
})();

const TENANT_COLORS: Record<string, string> = {
  T001: "#d4a84f",
  T002: "#5b9fd6",
  T003: "#9b87d6",
};

// --- Types ---
interface Tenant {
  tenant_id: string;
  tenant_name: string;
  namespace: string;
  cloud_profile: string;
  status: string;
  requests_processed: number;
  normal_events: number;
  suspicious_events: number;
  last_event_at: string | null;
  sensor_status: string;
  detection_status: string;
}

interface Alert {
  alert_id: number;
  tenant_id: string;
  event_type: string;
  risk_score: number;
  severity: string;
  ml_confidence: number;
  context_risk: number;
  status: string;
  created_at: string;
  details?: {
    detection_id?: string;
    event_id?: number;
    rule?: string;
    namespace?: string;
    correlated?: boolean;
    sanitized_signature?: string;
    features?: number[];
    model_name?: string;
    normal_probability?: number;
    suspicious_probability?: number;
    ml_confidence?: number;
    predicted_class?: string;
    classification?: string;
    requires_security_review?: boolean;
    recommended_action?: string;
    detection_sources?: Array<{
      source: string;
      status: string;
      detail: string;
    }>;
    behavioral_analysis?: {
      baseline_status?: string;
      baseline_samples?: number;
      min_samples_required?: number;
      is_anomalous?: boolean;
      anomaly_score?: number | null;
      anomalies?: Array<{
        category: string;
        code: string;
        severity: string;
        description: string;
        observed?: number | string;
        baseline?: number | string;
        ratio?: number;
      }>;
      summary?: string;
    };
    rule_matches?: {
      engine_version?: string;
      matched?: boolean;
      match_count?: number;
      rule_ids?: string[];
      highest_severity?: string | null;
      matches?: Array<{
        rule_id: string;
        rule_name: string;
        severity_recommendation: string;
        confidence: number;
        mitre_technique_id?: string | null;
        explanation: string;
      }>;
    };
    sequence_correlation?: {
      correlation_type?: string;
      tenant_id?: string;
      stages?: string[];
      related_event_ids?: number[];
      summary?: string;
    } | null;
    incident_info?: {
      incident_id?: number;
      signature?: string;
      tenant_ids?: string[];
      event_ids?: number[];
      severity?: string;
      time_delta_seconds?: number;
    } | null;
    risk_breakdown?: {
      formula?: string;
      model_probability_suspicious?: number;
      model_probability_normal?: number;
      model_confidence?: number;
      event_severity_input?: number;
      context_risk_input?: number;
      context_breakdown?: {
        dominant_source?: string;
        candidate_signals?: Record<string, number>;
        aggregation_method?: string;
      };
      composite_risk_score?: number;
      severity_level?: string;
      recommended_action?: string;
    };
    threat_intel?: {
      is_mapped?: boolean;
      technique_id?: string;
      technique_name?: string;
      tactic?: string;
      confidence?: number;
      mapping_status?: string;
      rationale?: string;
      technique_url?: string | null;
      data_components?: string[];
      detection_strategy?: string;
    };
    structured_explanation?: {
      what_happened?: string;
      why_detected?: string;
      what_was_unusual?: string;
      supporting_evidence?: Record<string, any>;
      model_explanation?: {
        architecture?: string;
        summary?: string;
        note?: string;
        top_factors?: Array<{
          feature: string;
          friendly_name: string;
          value: number;
          contribution_pct: number;
        }>;
      };
      why_analyst_should_care?: string;
      recommended_next_steps?: string[];
      detection_sources?: Array<{
        source: string;
        status: string;
        detail: string;
      }>;
    };
    explanation?: {
      summary?: string;
      top_factors?: Array<{
        feature: string;
        friendly_name: string;
        value: number;
        contribution_pct: number;
      }>;
      attributions?: Record<string, number>;
      structured?: Alert["details"] extends { structured_explanation?: infer T } ? T : never;
    };
  };
}

const MITRE_ID_RE = /^T\d{4}(?:\.\d{3})?$/;
const MITRE_TECHNIQUES_BROWSE = "https://attack.mitre.org/techniques/";
function safeMitreUrl(techniqueId?: string | null, explicitUrl?: string | null): string | null {
  if (!techniqueId || !MITRE_ID_RE.test(techniqueId.trim())) return null;
  if (explicitUrl && explicitUrl.startsWith("https://attack.mitre.org/techniques/")) {
    return explicitUrl;
  }
  return `${MITRE_TECHNIQUES_BROWSE}${techniqueId.trim().replace(".", "/")}/`;
}

/** Canonical 90/10 classification decision rule matching backend monitoring/collector.py. */
function classifyProbabilities(normalProb: number, suspiciousProb: number): {
  isNormal: boolean;
  label: "NORMAL" | "SECURITY ALERT" | "HIGH SUSPICION ALERT";
} {
  const valid =
    Number.isFinite(normalProb) &&
    Number.isFinite(suspiciousProb) &&
    normalProb >= 0 &&
    normalProb <= 100 &&
    suspiciousProb >= 0 &&
    suspiciousProb <= 100;
  if (!valid) return { isNormal: false, label: "SECURITY ALERT" };
  if (normalProb >= 90 && suspiciousProb <= 10) return { isNormal: true, label: "NORMAL" };
  if (suspiciousProb >= 90) return { isNormal: false, label: "HIGH SUSPICION ALERT" };
  return { isNormal: false, label: "SECURITY ALERT" };
}

interface Incident {
  incident_id: number;
  title?: string;
  description?: string;
  signature: string;
  severity: string;
  risk_score?: number;
  status?: string;
  tenant_ids: string[];
  event_ids: number[];
  created_at?: string;
}

interface ResponseAction {
  action_id: number;
  alert_id: number;
  tenant_id: string;
  action: string;
  status: string;
  approved_by?: string;
  policy_yaml?: string;
  created_at: string;
}

interface FedRound {
  round_id: number;
  participating_clients: number;
  global_loss: number;
  global_accuracy: number;
  global_f1: number;
  notes?: string;
}

interface ConfusionMatrix {
  tp: number;
  fp: number;
  fn: number;
  tn: number;
}

interface SystemStats {
  total_events: number;
  normal_events?: number;
  suspicious_events: number;
  total_alerts: number;
  high_risk_alerts: number;
  total_incidents: number;
  quarantined_count: number;
  pending_approvals: number;
  latest_round: number;
  current_risk_level: string;
  avg_risk_score: number;
  tenants: Tenant[];
}

interface SimulationState {
  session_id: string | null;
  mode: string;
  scenario_label?: string;
  status: string;
  speed: number;
  max_events?: number;
  progress_pct?: number;
  workflow_step?: number;
  workflow_label?: string;
  active_tenant?: string | null;
  fl_status?: string;
  last_error?: string | null;
  total_events: number;
  normal_events: number;
  suspicious_events: number;
  incidents_count: number;
}

interface TimelineItem {
  id: number;
  timestamp: string;
  type: string;
  title: string;
  description: string;
  tenant_id: string;
  severity: string;
}

interface SimulationReport {
  session_id: string | null;
  mode: string;
  scenario_label?: string;
  status?: string;
  generated_at: string;
  total_events: number;
  normal_events: number;
  suspicious_events: number;
  suspicious_percentage: number;
  cloud_breakdown: Record<
    string,
    {
      name: string;
      requests_processed: number;
      normal_events: number;
      suspicious_events: number;
      threat_ratio: number;
    }
  >;
  total_incidents: number;
  total_alerts: number;
  pending_approvals?: number;
  approved_quarantines?: number;
  federated_rounds_completed: number;
  latest_model_accuracy: number | null;
  latest_model_f1?: number | null;
  latest_model_loss?: number | null;
  avg_risk_score?: number;
  overall_threat_level: string;
  security_assessment?: string;
  recommendation: string;
}

interface ChatMessage {
  sender: "user" | "shen";
  text: string;
  time: string;
}

const FEATURE_NAMES = [
  "Event Type Code",
  "Process Category",
  "Falco Priority",
  "Privilege Indicator",
  "Network Indicator",
  "Event Frequency",
  "Hour of Day",
  "File Access Indicator",
];

const SIMULATION_WORKFLOW_STEPS = [
  { step: 1, label: "Initialization", desc: "Session, tenants & counters" },
  { step: 2, label: "Live Cloud Activity", desc: "AWS · Azure · GCP traffic" },
  { step: 3, label: "AI Threat Detection", desc: "ThreatMLP inference & risk" },
  { step: 4, label: "Cross-Cloud Intel", desc: "Correlation & attack graph" },
  { step: 5, label: "Security Response", desc: "Policy & admin approval" },
  { step: 6, label: "Final Report", desc: "Summary & assessment" },
];

type FlowIconType = "tenant" | "sensor" | "features" | "neural" | "intelligence" | "policy" | "federated";

const PIPELINE_STAGES: Array<{ id: string; icon: FlowIconType; name: string; sub: string }> = [
  { id: "tenant_event", icon: "tenant", name: "CLOUD TENANTS", sub: "AWS · Azure · GCP" },
  { id: "falco_sensor", icon: "sensor", name: "FALCO SENSOR", sub: "eBPF Runtime Probe" },
  { id: "feature_extraction", icon: "features", name: "8-FEATURE VECTOR", sub: "Canonical Schema" },
  { id: "neural_detection", icon: "neural", name: "THREATMLP", sub: "8 → 64 → 32 → 2" },
  { id: "cross_cloud_intelligence", icon: "intelligence", name: "CROSS-CLOUD INTEL", sub: "300s Window & MITRE" },
  { id: "risk_enforcement", icon: "policy", name: "RISK & POLICY", sub: "0.5M + 0.3S + 0.2C" },
  { id: "federated_learning", icon: "federated", name: "FEDERATED AVG", sub: "Weighted FedAvg" },
];

const ARCHITECTURE_TOUR_STEPS = [
  {
    title: "Cloud tenants",
    description: "AWS (T001), Azure (T002), and GCP (T003) generate runtime events independently, keeping each tenant's raw telemetry local.",
  },
  {
    title: "Falco collector & ingestion",
    description: "Falco eBPF probe payloads and simulation events enter via /api/events/ingest and are normalized by monitoring/collector.py.",
  },
  {
    title: "Canonical 8-feature vector",
    description: "Events are mapped into the fixed float32 8-feature schema aligned with ToN-IoT, CSE-CIC-IDS2018, and UNSW-NB15.",
  },
  {
    title: "ThreatMLP & explainability",
    description: "ThreatNeuralNet / ThreatMLP (8 → 64 → 32 → 2, ReLU, Dropout 0.2, Adam) classifies Normal vs. Suspicious with feature attribution.",
  },
  {
    title: "Weighted FedAvg",
    description: "FederatedCoordinator aggregates tenant model weights only (W = Σ (n_k / N) W_k) without pooling raw tenant logs.",
  },
  {
    title: "Cross-cloud intel, MITRE & risk",
    description: "Correlates sanitized signatures in a 300s sliding window, maps MITRE ATT&CK techniques, updates the Attack Graph, and scores R = 0.5M + 0.3S + 0.2C.",
  },
  {
    title: "Admin approval & Calico policy",
    description: "Proposes Calico NetworkPolicy isolation YAML gated by administrator Approve / Reject review in the SOC dashboard.",
  },
];

function FlowIcon({ type }: { type: FlowIconType }) {
  let graphic: React.ReactNode;
  switch (type) {
    case "tenant":
      graphic = (
        <>
          <path d="m24 7 15 8.5v17L24 41l-15-8.5v-17z" />
          <path d="m9 15.5 15 9 15-9M24 24.5V41" />
        </>
      );
      break;
    case "sensor":
      graphic = (
        <>
          <path d="M12 32a17 17 0 0 1 24-15" />
          <path d="M16 32a12 12 0 0 1 16-10" />
          <path d="M24 32 36 14M18 37h20" />
          <circle className="flow-icon-dot" cx="24" cy="32" r="2" />
        </>
      );
      break;
    case "features":
      graphic = (
        <>
          <rect x="13" y="13" width="22" height="22" rx="4" />
          <path d="M18 8v5m6-5v5m6-5v5m-12 22v5m6-5v5m6-5v5M8 18h5m-5 6h5m-5 6h5m22-12h5m-5 6h5m-5 6h5" />
          <path d="M17 25h4l2-5 3 10 2-5h3" />
        </>
      );
      break;
    case "neural":
      graphic = (
        <>
          <path d="m12 13 12 11m12-11L24 24m-12 11 12-11m12 11L24 24" />
          <circle cx="12" cy="13" r="3" />
          <circle cx="36" cy="13" r="3" />
          <circle cx="12" cy="35" r="3" />
          <circle cx="36" cy="35" r="3" />
          <circle className="flow-icon-dot" cx="24" cy="24" r="3.5" />
        </>
      );
      break;
    case "intelligence":
      graphic = (
        <>
          <path d="M24 24 11 12m13 12 14-12M24 24l-13 13m13-13 14 13" />
          <circle cx="11" cy="12" r="3.5" />
          <circle cx="38" cy="12" r="3.5" />
          <circle cx="11" cy="37" r="3.5" />
          <circle cx="38" cy="37" r="3.5" />
          <path className="flow-icon-center" d="m24 15 8 4.5v9L24 33l-8-4.5v-9z" />
        </>
      );
      break;
    case "policy":
      graphic = (
        <>
          <path d="M24 7 37 12v11c0 8.5-5.5 14.5-13 18-7.5-3.5-13-9.5-13-18V12z" />
          <path d="m18 24 4 4 8-8" />
        </>
      );
      break;
    case "federated":
      graphic = (
        <>
          <circle cx="24" cy="24" r="15" />
          <ellipse cx="24" cy="24" rx="7" ry="15" />
          <path d="M10 18h28M9 24h30M10 30h28" />
        </>
      );
      break;
  }
  return <svg className="flow-icon-svg" viewBox="0 0 48 48" aria-hidden="true">{graphic}</svg>;
}

function PacketTrack({
  d,
  active,
  suspicious = false,
  delay = 0,
  reverse = false,
}: {
  d: string;
  active: boolean;
  suspicious?: boolean;
  delay?: number;
  reverse?: boolean;
}) {
  if (!active) return null;
  return (
    <path
      className={`svg-packet-track${reverse ? " reverse" : ""}${suspicious ? " is-threat" : ""}`}
      d={d}
      style={{ animationDelay: `${delay}s` }}
    />
  );
}

const CHART_TOOLTIP_STYLE = {
  backgroundColor: "var(--bg-secondary)",
  borderColor: "var(--border-color)",
  color: "var(--text-main)",
  borderRadius: "8px",
  fontSize: "12px",
};

export default function App() {
  const [activeSection, setActiveSection] = useState("overview");
  const [theme, setTheme] = useState<"dark" | "light">(
    () => localStorage.getItem("shen-theme") === "light" ? "light" : "dark",
  );
  const [themeTransition, setThemeTransition] = useState<{
    id: number;
    direction: "to-light" | "to-dark";
  } | null>(null);
  const themeTransitionId = useRef(0);
  const [apiError, setApiError] = useState<string | null>(null);

  useEffect(() => {
    document.documentElement.dataset.theme = theme;
    localStorage.setItem("shen-theme", theme);
  }, [theme]);

  useEffect(() => {
    if (!themeTransition) return;
    const timeoutId = window.setTimeout(() => setThemeTransition(null), 900);
    return () => window.clearTimeout(timeoutId);
  }, [themeTransition]);

  function handleThemeToggle() {
    const nextTheme = theme === "dark" ? "light" : "dark";
    themeTransitionId.current += 1;
    setThemeTransition({
      id: themeTransitionId.current,
      direction: nextTheme === "light" ? "to-light" : "to-dark",
    });
    setTheme(nextTheme);
  }

  // Backend Data State
  const [stats, setStats] = useState<SystemStats | null>(null);
  const [tenants, setTenants] = useState<Tenant[]>([]);
  const [alerts, setAlerts] = useState<Alert[]>([]);
  const [incidents, setIncidents] = useState<Incident[]>([]);
  const [responses, setResponses] = useState<ResponseAction[]>([]);
  const [rounds, setRounds] = useState<FedRound[]>([]);
  const [confusionMatrix, setConfusionMatrix] = useState<ConfusionMatrix>({ tp: 0, fp: 0, fn: 0, tn: 0 });
  const [timelineItems, setTimelineItems] = useState<TimelineItem[]>([]);
  const [report, setReport] = useState<SimulationReport | null>(null);
  const [selectedEvent, setSelectedEvent] = useState<Alert | null>(null);
  const [liveIntelTrigger, setLiveIntelTrigger] = useState<number>(0);
  const [flRunning, setFlRunning] = useState<boolean>(false);
  const [flMessage, setFlMessage] = useState<string | null>(null);

  // Simulation Controls State
  const [simState, setSimState] = useState<SimulationState>({
    session_id: null,
    mode: "normal_operations",
    scenario_label: "NORMAL OPS",
    status: "idle",
    speed: 1.0,
    max_events: 18,
    progress_pct: 0,
    workflow_step: 0,
    workflow_label: "Idle — Ready to Simulate",
    active_tenant: null,
    fl_status: "idle",
    total_events: 0,
    normal_events: 0,
    suspicious_events: 0,
    incidents_count: 0,
  });
  const [simMode, setSimMode] = useState<"normal_operations" | "attack_simulation">("normal_operations");
  const simModeRef = useRef<"normal_operations" | "attack_simulation">("normal_operations");
  useEffect(() => {
    simModeRef.current = simMode;
  }, [simMode]);
  const [simSpeed, setSimSpeed] = useState<number>(1.0);
  const [simMaxEvents, setSimMaxEvents] = useState<number>(18);
  const [activeStage, setActiveStage] = useState<string>("idle");
  const [lastThreatTenant, setLastThreatTenant] = useState<string | null>(null);
  const [simBusy, setSimBusy] = useState<boolean>(false);

  // Filter state for live log
  const [searchQuery, setSearchQuery] = useState("");
  const [tenantFilter, setTenantFilter] = useState("all");
  const [severityFilter, setSeverityFilter] = useState("all");
  const [classFilter, setClassFilter] = useState("all");

  // Chatbot State
  const [chatOpen, setChatOpen] = useState(false);
  const [chatInput, setChatInput] = useState("");
  const [chatLoading, setChatLoading] = useState(false);
  const [chatMessages, setChatMessages] = useState<ChatMessage[]>([
    {
      sender: "shen",
      text: "SHEN Security Intelligence Assistant online. Monitoring AWS (T001), Azure (T002), and GCP (T003). Ask about flagged threats, cross-cloud incidents, or federated learning rounds.",
      time: new Date().toLocaleTimeString(),
    },
  ]);

  // Architecture Diagram State
  const [archZoomed, setArchZoomed] = useState(false);
  const [architectureTourStep, setArchitectureTourStep] = useState<number | null>(null);

  // Policy Modal, Investigation Modal & Toast
  const [selectedPolicyYaml, setSelectedPolicyYaml] = useState<string | null>(null);
  const [inspectedAlert, setInspectedAlert] = useState<Alert | null>(null);
  const [actionMessage, setActionMessage] = useState<string | null>(null);

  // Refs (avoid stale closures & throttle REST refresh storms)
  const wsRef = useRef<WebSocket | null>(null);
  const [wsConnected, setWsConnected] = useState(false);
  const simSpeedRef = useRef<number>(1.0);
  const stageTimersRef = useRef<number[]>([]);
  const intelThrottleRef = useRef<number | null>(null);
  const actionToastTimerRef = useRef<number | null>(null);

  useEffect(() => {
    simSpeedRef.current = simSpeed;
  }, [simSpeed]);

  const clearStageTimers = useCallback(() => {
    stageTimersRef.current.forEach((id) => window.clearTimeout(id));
    stageTimersRef.current = [];
  }, []);

  const scheduleIntelRefresh = useCallback(() => {
    if (intelThrottleRef.current !== null) return;
    intelThrottleRef.current = window.setTimeout(() => {
      intelThrottleRef.current = null;
      setLiveIntelTrigger((prev) => prev + 1);
    }, 750);
  }, []);

  const showToast = useCallback((msg: string) => {
    setActionMessage(msg);
    if (actionToastTimerRef.current !== null) {
      window.clearTimeout(actionToastTimerRef.current);
    }
    actionToastTimerRef.current = window.setTimeout(() => {
      setActionMessage(null);
      actionToastTimerRef.current = null;
    }, 4000);
  }, []);

  const runStageSequence = useCallback(
    (stages: string[], stepMs = 150) => {
      clearStageTimers();
      stages.forEach((stage, idx) => {
        if (idx === 0) {
          setActiveStage(stage);
        } else {
          const timerId = window.setTimeout(() => {
            setActiveStage(stage);
          }, idx * stepMs);
          stageTimersRef.current.push(timerId);
        }
      });
    },
    [clearStageTimers],
  );

  // Cleanup timers on unmount
  useEffect(() => {
    return () => {
      clearStageTimers();
      if (intelThrottleRef.current !== null) window.clearTimeout(intelThrottleRef.current);
      if (actionToastTimerRef.current !== null) window.clearTimeout(actionToastTimerRef.current);
    };
  }, [clearStageTimers]);

  useEffect(() => {
    if (architectureTourStep === null) return;
    const timer = window.setTimeout(() => {
      setArchitectureTourStep((step) =>
        step !== null && step < ARCHITECTURE_TOUR_STEPS.length - 1 ? step + 1 : null,
      );
    }, 3000);
    return () => window.clearTimeout(timer);
  }, [architectureTourStep]);

  const loadInitialData = useCallback(async () => {
    try {
      const [
        tenantsRes,
        alertsRes,
        incRes,
        respRes,
        roundsRes,
        analyticsRes,
        timelineRes,
        statusRes,
      ] = await Promise.all([
        fetch(`${API_BASE}/api/tenants`).then((r) => (r.ok ? r.json() : [])),
        fetch(`${API_BASE}/api/alerts?limit=50`).then((r) => (r.ok ? r.json() : [])),
        fetch(`${API_BASE}/api/intelligence/incidents?limit=20`).then((r) => (r.ok ? r.json() : [])),
        fetch(`${API_BASE}/api/security/actions?limit=30`).then((r) => (r.ok ? r.json() : [])),
        fetch(`${API_BASE}/api/federated/rounds`).then((r) => (r.ok ? r.json() : [])),
        fetch(`${API_BASE}/api/analytics/charts`).then((r) => (r.ok ? r.json() : null)),
        fetch(`${API_BASE}/api/simulation/timeline`).then((r) => (r.ok ? r.json() : [])),
        fetch(`${API_BASE}/api/simulation/status`).then((r) => (r.ok ? r.json() : null)),
      ]);

      // /api/simulation/status embeds authoritative stats; eliminates a redundant /api/stats request on load.
      if (statusRes?.stats) {
        setStats(statusRes.stats);
      } else {
        const statsFallback = await fetch(`${API_BASE}/api/stats`).then((r) => (r.ok ? r.json() : null)).catch(() => null);
        if (statsFallback) setStats(statsFallback);
      }
      if (Array.isArray(tenantsRes)) setTenants(tenantsRes);
      if (Array.isArray(alertsRes)) {
        setAlerts(alertsRes);
        setSelectedEvent((prev) => {
          if (alertsRes.length === 0) return null;
          if (!prev) return alertsRes[0];
          const updated = alertsRes.find((a: Alert) => a.alert_id === prev.alert_id);
          return updated || prev;
        });
      }
      if (Array.isArray(incRes)) setIncidents(incRes);
      if (Array.isArray(respRes)) setResponses(respRes);
      if (Array.isArray(roundsRes)) setRounds(roundsRes);
      if (analyticsRes?.confusion_matrix) setConfusionMatrix(analyticsRes.confusion_matrix);
      if (Array.isArray(timelineRes)) setTimelineItems(timelineRes);
      if (statusRes) {
        setSimState((prev) => ({ ...prev, ...statusRes }));
        if (statusRes.status === "completed") {
          const repRes = await fetch(`${API_BASE}/api/simulation/report`);
          if (repRes.ok) setReport(await repRes.json());
        }
      }
      setApiError(null);
    } catch (e) {
      console.error("Failed to load initial REST telemetry", e);
      setApiError("Backend API is currently unreachable. Check that FastAPI is running and retry.");
    }
  }, []);

  useEffect(() => {
    loadInitialData();
  }, [loadInitialData]);

  const handleSelectEventById = useCallback(
    async (eventId: number) => {
      const elem = document.getElementById("ai-detection");
      if (elem) elem.scrollIntoView({ behavior: "smooth" });
      setActiveSection("ai-detection");

      const foundAlert = alerts.find(
        (a) => a.alert_id === eventId || a.details?.event_id === eventId,
      );
      if (foundAlert) {
        setSelectedEvent(foundAlert);
        return;
      }
      try {
        const res = await fetch(`${API_BASE}/api/simulation/events?limit=100`);
        if (res.ok) {
          const evs = await res.json();
          const match = evs.find((e: any) => e.event_id === eventId);
          if (match) {
            setSelectedEvent({
              alert_id: match.event_id,
              tenant_id: match.tenant_id,
              event_type: match.event_type,
              risk_score: match.raw_json?.risk_score ?? 0,
              severity: match.priority || "informational",
              ml_confidence: match.confidence ?? 0,
              context_risk: match.raw_json?.context_risk ?? 0,
              status: "recorded",
              created_at: match.timestamp,
              details: {
                event_id: match.event_id,
                rule: match.rule,
                features: [],
                model_name: "Recorded Event",
                explanation: {
                  summary: `Observed '${match.rule}' on ${match.tenant_id}. (No separate alert row was generated for this event.)`,
                },
              },
            });
          }
        }
      } catch (err) {
        console.error("Failed to fetch event detail", err);
      }
    },
    [alerts],
  );

  // WebSocket message handler (uses refs so no stale closures)
  const handleWebSocketMessage = useCallback(
    (msg: { event_type: string; data: any }) => {
      const { event_type, data } = msg;

      if (event_type === "initial_state") {
        if (data.state) {
          setSimState((prev) => ({ ...prev, ...data.state }));
          if (
            (data.state.status === "running" || data.state.status === "paused") &&
            (data.state.mode === "normal_operations" || data.state.mode === "attack_simulation")
          ) {
            setSimMode(data.state.mode);
          }
        }
        if (data.stats) setStats(data.stats);
        if (Array.isArray(data.timeline)) setTimelineItems(data.timeline);
        if (data.report) setReport(data.report);
      } else if (event_type === "simulation_started") {
        clearStageTimers();
        setReport(null);
        setLastThreatTenant(null);
        const startedMode = data.mode === "attack_simulation" ? "attack_simulation" : "normal_operations";
        setSimMode(startedMode);
        simModeRef.current = startedMode;
        if (data.state) {
          setSimState((prev) => ({ ...prev, ...data.state }));
        } else {
          setSimState((prev) => ({
            ...prev,
            session_id: data.session_id,
            status: "running",
            mode: data.mode,
            speed: data.speed,
            max_events: data.max_events ?? prev.max_events,
            progress_pct: 0,
            workflow_step: 1,
            total_events: 0,
            normal_events: 0,
            suspicious_events: 0,
            incidents_count: 0,
          }));
        }
        setAlerts([]);
        setIncidents([]);
        setResponses([]);
        setSelectedEvent(null);
        setConfusionMatrix({ tp: 0, fp: 0, fn: 0, tn: 0 });
        setTimelineItems(data.timeline_item ? [data.timeline_item] : []);
        setActiveStage("tenant_event");
      } else if (event_type === "cloud_request_generated") {
        const stepMs = Math.max(70, Math.round(130 / Math.max(0.25, simSpeedRef.current)));
        runStageSequence(["tenant_event", "falco_sensor", "feature_extraction"], stepMs);
        if (data.state) {
          setSimState((prev) => ({ ...prev, ...data.state }));
        } else if (data.tenant_id) {
          setSimState((prev) => ({ ...prev, active_tenant: data.tenant_id, workflow_step: 2 }));
        }
      } else if (event_type === "detection_completed") {
        const stepMs = Math.max(70, Math.round(130 / Math.max(0.25, simSpeedRef.current)));
        runStageSequence(["neural_detection", "cross_cloud_intelligence", "risk_enforcement"], stepMs);
        const { result, tenant_state, stats: updatedStats, state: updatedState, timeline_item } = data;

        if (updatedStats) {
          setStats(updatedStats);
          if (Array.isArray(updatedStats.tenants)) {
            setTenants(updatedStats.tenants);
          }
        } else if (tenant_state?.tenant_id) {
          setTenants((prev) =>
            prev.map((t) => (t.tenant_id === tenant_state.tenant_id ? { ...t, ...tenant_state } : t)),
          );
        }

        if (updatedState) {
          setSimState((prev) => ({ ...prev, ...updatedState }));
        }

        if (result?.is_suspicious) {
          setLastThreatTenant(result.tenant_id);
        } else if (lastThreatTenant === result?.tenant_id) {
          setLastThreatTenant(null);
        }

        if (result) {
          const liveEvent: Alert = {
            alert_id: result.alert_id ?? result.event_id ?? 0,
            tenant_id: result.tenant_id,
            event_type: result.event_type,
            risk_score: result.risk_score,
            severity: result.risk_level,
            ml_confidence: result.suspicious_probability ?? result.ml_confidence,
            context_risk: result.context_risk ?? (result.incident_info ? 85.0 : 15.0),
            status: result.alert_id ? "open" : "normal",
            created_at: result.timestamp || new Date().toISOString(),
            details: {
              detection_id: result.detection_id,
              event_id: result.event_id,
              rule: result.rule,
              sanitized_signature: result.sanitized_signature,
              features: result.features,
              model_name: result.model_name,
              normal_probability: result.normal_probability,
              suspicious_probability: result.suspicious_probability,
              ml_confidence: result.ml_confidence,
              predicted_class: result.predicted_class,
              classification: result.classification,
              requires_security_review: result.requires_security_review,
              recommended_action: result.recommended_action,
              explanation: result.explanation,
              structured_explanation: result.structured_explanation,
              detection_sources: result.detection_sources,
              behavioral_analysis: result.behavioral_analysis,
              rule_matches: result.rule_matches,
              sequence_correlation: result.sequence_correlation,
              incident_info: result.incident_info,
              risk_breakdown: result.risk_breakdown,
              threat_intel: result.threat_intel,
              correlated: result.cross_tenant_correlated,
            },
          };
          // Always update the left ThreatMLP Neural Inference panel with the latest live event
          setSelectedEvent(liveEvent);
          // Only route events requiring security review (outside NORMAL 90/10) to Security Alert Stream
          if (result.alert_id) {
            setAlerts((prev) => [liveEvent, ...prev.filter((a) => a.alert_id !== liveEvent.alert_id).slice(0, 49)]);
          }
        }

        if (result?.enforcement?.action_id) {
          const enf = result.enforcement as ResponseAction;
          setResponses((prev) => [enf, ...prev.filter((r) => r.action_id !== enf.action_id).slice(0, 29)]);
        }

        if (timeline_item) {
          setTimelineItems((prev) => [timeline_item, ...prev.slice(0, 49)]);
        }

        // Update confusion matrix dynamically from backend every event (no extra REST call!)
        scheduleIntelRefresh();
      } else if (
        event_type === "threat_intelligence_updated" ||
        event_type === "attack_graph_updated" ||
        event_type === "incident_investigation_updated"
      ) {
        scheduleIntelRefresh();
      } else if (event_type === "incident_created") {
        setActiveStage("cross_cloud_intelligence");
        if (data.incident) {
          setIncidents((prev) => {
            const exists = prev.some((i) => i.incident_id === data.incident.incident_id);
            if (exists) {
              return prev.map((i) => (i.incident_id === data.incident.incident_id ? { ...i, ...data.incident } : i));
            }
            return [data.incident, ...prev.slice(0, 19)];
          });
        }
        if (data.state) setSimState((prev) => ({ ...prev, ...data.state }));
        if (data.timeline_item) setTimelineItems((prev) => [data.timeline_item, ...prev.slice(0, 49)]);
      } else if (event_type === "security_action_proposed") {
        if (data.timeline_item) setTimelineItems((prev) => [data.timeline_item, ...prev.slice(0, 49)]);
      } else if (event_type === "security_action_updated") {
        if (data.stats) setStats(data.stats);
        loadInitialData();
      } else if (event_type === "federated_round_started") {
        clearStageTimers();
        setActiveStage("federated_learning");
        setSimState((prev) => ({ ...prev, fl_status: "training" }));
        if (data.timeline_item) setTimelineItems((prev) => [data.timeline_item, ...prev.slice(0, 49)]);
      } else if (event_type === "federated_round_completed") {
        clearStageTimers();
        setActiveStage("idle");
        setSimState((prev) => ({ ...prev, fl_status: "completed" }));
        const newRound: FedRound = {
          round_id: data.round_id,
          participating_clients: data.participating_clients || 3,
          global_loss: data.loss,
          global_accuracy: data.accuracy,
          global_f1: data.f1,
        };
        setRounds((prev) => {
          const filtered = prev.filter((r) => r.round_id !== newRound.round_id);
          return [...filtered, newRound].sort((a, b) => a.round_id - b.round_id);
        });
      } else if (event_type === "federated_round_skipped") {
        clearStageTimers();
        setActiveStage("idle");
        setSimState((prev) => ({ ...prev, fl_status: "skipped" }));
        if (data.reason) setFlMessage(data.reason);
      } else if (event_type === "simulation_paused") {
        clearStageTimers();
        setSimState((prev) => ({ ...prev, ...(data.state || {}), status: "paused" }));
        if (data.timeline_item) setTimelineItems((prev) => [data.timeline_item, ...prev.slice(0, 49)]);
      } else if (event_type === "simulation_resumed") {
        setSimState((prev) => ({ ...prev, ...(data.state || {}), status: "running" }));
        if (data.timeline_item) setTimelineItems((prev) => [data.timeline_item, ...prev.slice(0, 49)]);
      } else if (event_type === "simulation_speed_changed") {
        if (typeof data.speed === "number") setSimSpeed(data.speed);
        if (data.state) setSimState((prev) => ({ ...prev, ...data.state }));
      } else if (event_type === "simulation_completed") {
        clearStageTimers();
        setActiveStage("idle");
        setLastThreatTenant(null);
        setSimState((prev) => ({ ...prev, ...(data.state || {}), status: "completed", workflow_step: 6, progress_pct: 100 }));
        if (data.report) setReport(data.report);
        if (data.stats) setStats(data.stats);
        if (data.timeline_item) setTimelineItems((prev) => [data.timeline_item, ...prev.slice(0, 49)]);
        scheduleIntelRefresh();
        loadInitialData();
      } else if (event_type === "simulation_failed") {
        clearStageTimers();
        setActiveStage("idle");
        setSimState((prev) => ({ ...prev, ...(data.state || {}), status: "failed", last_error: data.error }));
      } else if (event_type === "simulation_reset") {
        clearStageTimers();
        const retainedMode = simModeRef.current;
        setSimState({
          session_id: null,
          mode: retainedMode,
          scenario_label: retainedMode === "attack_simulation" ? "ATTACK CAMPAIGN" : "NORMAL OPS",
          status: "idle",
          speed: simSpeedRef.current,
          max_events: simMaxEvents,
          progress_pct: 0,
          workflow_step: 0,
          workflow_label: "Idle — Ready to Simulate",
          active_tenant: null,
          fl_status: "idle",
          total_events: 0,
          normal_events: 0,
          suspicious_events: 0,
          incidents_count: 0,
        });
        setActiveStage("idle");
        setLastThreatTenant(null);
        setSelectedEvent(null);
        setReport(null);
        setTimelineItems([]);
        setAlerts([]);
        setIncidents([]);
        setResponses([]);
        setConfusionMatrix({ tp: 0, fp: 0, fn: 0, tn: 0 });
        setFlMessage(null);
        scheduleIntelRefresh();
        loadInitialData();
      }
    },
    [clearStageTimers, lastThreatTenant, loadInitialData, runStageSequence, scheduleIntelRefresh, simMaxEvents],
  );

  // Keep latest message handler in ref for persistent WebSocket
  const wsHandlerRef = useRef(handleWebSocketMessage);
  useEffect(() => {
    wsHandlerRef.current = handleWebSocketMessage;
  }, [handleWebSocketMessage]);

  // Setup WebSocket connection with duplicate-connection guard, exponential backoff, and reconnect state sync
  useEffect(() => {
    if (!WS_BASE) return;

    let ws: WebSocket | null = null;
    let reconnectTimer: number | undefined;
    let pingTimer: number | undefined;
    let disposed = false;
    let retryAttempt = 0;
    let hasConnectedOnce = false;

    const scheduleReconnect = () => {
      if (disposed) return;
      const baseDelay = Math.min(30000, 1000 * Math.pow(2, retryAttempt));
      const jitter = Math.round(Math.random() * 500);
      retryAttempt = Math.min(retryAttempt + 1, 6);
      reconnectTimer = window.setTimeout(connectWS, baseDelay + jitter);
    };

    const connectWS = () => {
      if (disposed) return;
      if (
        wsRef.current &&
        (wsRef.current.readyState === WebSocket.OPEN || wsRef.current.readyState === WebSocket.CONNECTING)
      ) {
        return;
      }
      try {
        ws = new WebSocket(WS_BASE);
      } catch (err) {
        console.error("WebSocket initialization failed", err);
        scheduleReconnect();
        return;
      }
      wsRef.current = ws;

      ws.onopen = () => {
        if (disposed) return;
        const isReconnect = hasConnectedOnce;
        hasConnectedOnce = true;
        retryAttempt = 0;
        setWsConnected(true);
        // Refresh full REST snapshot after reconnecting (e.g. after Render restart/deploy)
        if (isReconnect) {
          loadInitialData();
          setLiveIntelTrigger((prev) => prev + 1);
        }
        if (pingTimer !== undefined) {
          window.clearInterval(pingTimer);
        }
        pingTimer = window.setInterval(() => {
          if (ws && ws.readyState === WebSocket.OPEN) {
            ws.send(JSON.stringify({ action: "ping" }));
          }
        }, 25000);
      };

      ws.onerror = () => {
        if (!disposed) setWsConnected(false);
      };

      ws.onclose = () => {
        if (pingTimer !== undefined) {
          window.clearInterval(pingTimer);
          pingTimer = undefined;
        }
        if (disposed) return;
        setWsConnected(false);
        if (wsRef.current === ws) wsRef.current = null;
        scheduleReconnect();
      };

      ws.onmessage = (event) => {
        try {
          const msg = JSON.parse(event.data);
          if (msg?.event_type === "pong") return;
          wsHandlerRef.current(msg);
        } catch (err) {
          console.error("WebSocket message parse error", err);
        }
      };
    };

    connectWS();

    return () => {
      disposed = true;
      setWsConnected(false);
      if (pingTimer !== undefined) window.clearInterval(pingTimer);
      if (reconnectTimer !== undefined) window.clearTimeout(reconnectTimer);
      if (ws) {
        ws.close();
        if (wsRef.current === ws) wsRef.current = null;
      }
    };
  }, [loadInitialData]);

  // Poll REST telemetry only when WebSocket is disconnected and simulation is running
  useEffect(() => {
    if (wsConnected || simState.status !== "running") return;
    const pollTimer = window.setInterval(() => {
      loadInitialData();
      setLiveIntelTrigger((prev) => prev + 1);
    }, 1500);
    return () => window.clearInterval(pollTimer);
  }, [wsConnected, simState.status, loadInitialData]);

  // Periodically refresh real confusion matrix once per intel cycle when events exist
  useEffect(() => {
    if (liveIntelTrigger === 0) return;
    let active = true;
    fetch(`${API_BASE}/api/analytics/charts`)
      .then((r) => (r.ok ? r.json() : null))
      .then((data) => {
        if (active && data?.confusion_matrix) {
          setConfusionMatrix(data.confusion_matrix);
        }
      })
      .catch(() => {});
    return () => {
      active = false;
    };
  }, [liveIntelTrigger]);

  // Simulation Controls
  const syncSimResponse = async (res: Response, refreshTelemetry = false) => {
    if (res.ok) {
      const nextState = await res.json();
      setSimState((prev) => ({ ...prev, ...nextState }));
    } else {
      setApiError(`Simulation control failed (HTTP ${res.status}).`);
    }
    if (refreshTelemetry) {
      await loadInitialData();
    }
  };

  const handleStartSim = async () => {
    if (simBusy) return;
    setSimBusy(true);
    setFlMessage(null);
    try {
      const selectedMode = simModeRef.current;
      const res = await fetch(`${API_BASE}/api/simulation/start`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          mode: selectedMode,
          speed: simSpeed,
          max_events: simMaxEvents,
          federated_interval: Math.max(6, Math.min(12, Math.floor(simMaxEvents / 2))),
        }),
      });
      await syncSimResponse(res, !wsConnected);
    } catch {
      setApiError("Unable to start simulation. Verify the backend is reachable.");
    } finally {
      setSimBusy(false);
    }
  };

  const handlePauseSim = async () => {
    try {
      const res = await fetch(`${API_BASE}/api/simulation/pause`, { method: "POST" });
      await syncSimResponse(res);
    } catch {
      setApiError("Unable to pause simulation.");
    }
  };

  const handleResumeSim = async () => {
    try {
      const res = await fetch(`${API_BASE}/api/simulation/resume`, { method: "POST" });
      await syncSimResponse(res);
    } catch {
      setApiError("Unable to resume simulation.");
    }
  };

  const handleStopSim = async () => {
    try {
      const res = await fetch(`${API_BASE}/api/simulation/stop`, { method: "POST" });
      await syncSimResponse(res, true);
    } catch {
      setApiError("Unable to stop simulation.");
    }
  };

  const handleResetSim = async () => {
    try {
      const res = await fetch(`${API_BASE}/api/simulation/reset`, { method: "POST" });
      setSelectedEvent(null);
      setActiveStage("idle");
      setReport(null);
      setTimelineItems([]);
      setFlMessage(null);
      await syncSimResponse(res, true);
    } catch {
      setApiError("Unable to reset simulation.");
    }
  };

  const handleSpeedChange = async (speed: number) => {
    setSimSpeed(speed);
    try {
      const res = await fetch(`${API_BASE}/api/simulation/speed`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ speed }),
      });
      await syncSimResponse(res);
    } catch {
      // Keep local speed preference cleanly
    }
  };

  const handleRunFlRound = async () => {
    if (flRunning) return;
    setFlRunning(true);
    setFlMessage(null);
    try {
      const res = await fetch(`${API_BASE}/api/federated/run-round?rounds=1&local_epochs=2`, { method: "POST" });
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const payload = await res.json();
      if (payload.status === "completed") {
        const latest = payload.result?.final_federated;
        showToast(
          latest
            ? `FedAvg Round ${latest.round_id} complete — Acc ${(latest.accuracy * 100).toFixed(1)}%, F1 ${(latest.f1 * 100).toFixed(1)}%`
            : "FedAvg round complete.",
        );
        await loadInitialData();
      } else {
        setFlMessage(payload.result?.message || "Insufficient isolated tenant telemetry to run a genuine FedAvg round.");
      }
    } catch {
      setFlMessage("Failed to trigger Federated Learning round.");
    } finally {
      setFlRunning(false);
    }
  };

  // Response approval
  const handleApproveAction = async (actionId: number) => {
    try {
      const res = await fetch(`${API_BASE}/api/security/actions/${actionId}/approve`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ user: "ciso-admin@shen.cloud" }),
      });
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const data = await res.json();
      showToast(`Authorized Action #${actionId}: ${data.status.toUpperCase()}`);
      loadInitialData();
    } catch {
      showToast(`Failed to authorize Action #${actionId}.`);
    }
  };

  const handleRejectAction = async (actionId: number) => {
    try {
      const res = await fetch(`${API_BASE}/api/security/actions/${actionId}/reject`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ user: "ciso-admin@shen.cloud" }),
      });
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      showToast(`Rejected Action #${actionId}`);
      loadInitialData();
    } catch {
      showToast(`Failed to reject Action #${actionId}.`);
    }
  };

  // Chatbot submission (supports direct prompt send from quick chips)
  const submitChatQuery = async (queryText: string) => {
    const trimmed = queryText.trim();
    if (!trimmed || chatLoading) return;
    setChatInput("");
    setChatMessages((prev) => [...prev, { sender: "user", text: trimmed, time: new Date().toLocaleTimeString() }]);
    setChatLoading(true);

    try {
      const res = await fetch(`${API_BASE}/api/chat`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ query: trimmed }),
      });
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const data = await res.json();
      setChatMessages((prev) => [
        ...prev,
        { sender: "shen", text: data.answer, time: new Date().toLocaleTimeString() },
      ]);
    } catch {
      setChatMessages((prev) => [
        ...prev,
        {
          sender: "shen",
          text: "Error communicating with SHEN AI backend. Verify that FastAPI is running.",
          time: new Date().toLocaleTimeString(),
        },
      ]);
    } finally {
      setChatLoading(false);
    }
  };

  const handleSendChat = async (e?: React.FormEvent) => {
    if (e) e.preventDefault();
    await submitChatQuery(chatInput);
  };

  // Filtered live alerts
  const filteredEvents = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return alerts.filter((a) => {
      const matchSearch =
        q === "" ||
        a.event_type.toLowerCase().includes(q) ||
        (a.details?.rule && a.details.rule.toLowerCase().includes(q)) ||
        a.tenant_id.toLowerCase().includes(q);
      const matchTenant = tenantFilter === "all" || a.tenant_id.toLowerCase() === tenantFilter.toLowerCase();
      const matchSeverity = severityFilter === "all" || a.severity.toLowerCase() === severityFilter.toLowerCase();
      const d = a.details || {};
      const sProb = typeof d.suspicious_probability === "number" ? d.suspicious_probability : a.ml_confidence;
      const nProb = typeof d.normal_probability === "number" ? d.normal_probability : Math.max(0, 100 - sProb);
      const cls = classifyProbabilities(nProb, sProb);
      const matchClass =
        classFilter === "all" ||
        (classFilter === "suspicious" && !cls.isNormal) ||
        (classFilter === "normal" && cls.isNormal);
      return matchSearch && matchTenant && matchSeverity && matchClass;
    });
  }, [alerts, searchQuery, tenantFilter, severityFilter, classFilter]);

  // Analytics Chart Data (strictly genuine values — no fake fallbacks)
  const cloudActivityData = useMemo(() => {
    const byId = new Map(tenants.map((t) => [t.tenant_id, t]));
    return [
      {
        tenant_id: "T001",
        name: "AWS (T001)",
        normal: byId.get("T001")?.normal_events || 0,
        suspicious: byId.get("T001")?.suspicious_events || 0,
        requests: byId.get("T001")?.requests_processed || 0,
      },
      {
        tenant_id: "T002",
        name: "Azure (T002)",
        normal: byId.get("T002")?.normal_events || 0,
        suspicious: byId.get("T002")?.suspicious_events || 0,
        requests: byId.get("T002")?.requests_processed || 0,
      },
      {
        tenant_id: "T003",
        name: "GCP (T003)",
        normal: byId.get("T003")?.normal_events || 0,
        suspicious: byId.get("T003")?.suspicious_events || 0,
        requests: byId.get("T003")?.requests_processed || 0,
      },
    ];
  }, [tenants]);

  const threatPieData = useMemo(() => {
    return tenants
      .map((t) => ({
        tenant_id: t.tenant_id,
        name: `${t.tenant_id} (${t.tenant_name.replace(" Cloud Environment", "").replace(" Cloud Platform", "")})`,
        value: t.suspicious_events || 0,
      }))
      .filter((item) => item.value > 0);
  }, [tenants]);

  const cmSummary = useMemo(() => {
    const { tp, fp, fn, tn } = confusionMatrix;
    const total = tp + fp + fn + tn;
    if (total === 0) return { total: 0, accuracy: null, precision: null, recall: null, f1: null };
    const accuracy = (tp + tn) / total;
    const precision = tp + fp > 0 ? tp / (tp + fp) : 0;
    const recall = tp + fn > 0 ? tp / (tp + fn) : 0;
    const f1 = precision + recall > 0 ? (2 * precision * recall) / (precision + recall) : 0;
    return { total, accuracy, precision, recall, f1 };
  }, [confusionMatrix]);

  // Selected event details for Left Column AI Analysis (strictly real backend values)
  const currentAnalysis = useMemo(() => {
    if (!selectedEvent) return null;
    const details = selectedEvent.details || {};
    const features = Array.isArray(details.features) ? details.features : [];
    const explanation = details.explanation;
    const hasSuspProb = typeof details.suspicious_probability === "number";
    const hasNormProb = typeof details.normal_probability === "number";
    const suspiciousProb = hasSuspProb ? details.suspicious_probability! : selectedEvent.ml_confidence;
    const normalProb = hasNormProb ? details.normal_probability! : Math.max(0, 100 - suspiciousProb);
    const cls = classifyProbabilities(normalProb, suspiciousProb);
    const classificationLabel = details.classification || cls.label;
    const isSuspicious = !cls.isNormal;

    const structured = details.structured_explanation || details.explanation?.structured;
    const intel = details.threat_intel;
    const mitreUrl = intel?.is_mapped ? safeMitreUrl(intel.technique_id, intel.technique_url) : null;
    const sources =
      (Array.isArray(details.detection_sources) && details.detection_sources) ||
      (Array.isArray(structured?.detection_sources) && structured.detection_sources) ||
      [];

    return {
      detection_id: details.detection_id,
      model_name: details.model_name || "ThreatMLP",
      rule: details.rule || selectedEvent.event_type || "Runtime Event",
      tenant_id: selectedEvent.tenant_id,
      recommended_action: details.recommended_action,
      correlated: Boolean(details.correlated),
      isSuspicious,
      classificationLabel,
      normalProb: normalProb.toFixed(1),
      suspiciousProb: suspiciousProb.toFixed(1),
      risk_score: selectedEvent.risk_score,
      severity: selectedEvent.severity,
      features,
      explanation,
      structured,
      sources,
      behavioral: details.behavioral_analysis,
      ruleMatches: details.rule_matches,
      sequenceCorrelation: details.sequence_correlation,
      intel,
      mitreUrl,
    };
  }, [selectedEvent]);

  const isRunning = simState.status === "running";
  const currentStep = simState.workflow_step || 0;
  const totalEventsDisplay = stats?.total_events ?? simState.total_events ?? 0;
  const suspiciousDisplay = stats?.suspicious_events ?? simState.suspicious_events ?? 0;
  const normalDisplay = stats?.normal_events ?? Math.max(0, totalEventsDisplay - suspiciousDisplay);
  const progressPct = simState.progress_pct ?? 0;
  const latestFlRound = rounds.length > 0 ? rounds[rounds.length - 1] : null;

  const tenantCards = [
    {
      id: "T001",
      short: "AWS",
      title: "Tenant T001 — AWS Cloud",
      namespace: "tenant-aws",
      boundary: "AWS VPC & EKS Boundary",
      themeClass: "aws-theme",
      badgeClass: "aws",
      strokeClass: "aws-stroke",
      nodes: [
        { title: "EC2 Compute", sub: "Worker Node" },
        { title: "Web Gateway", sub: "Pod: envoy-gw" },
        { title: "RDS Aurora", sub: "State Store" },
      ],
    },
    {
      id: "T002",
      short: "Azure",
      title: "Tenant T002 — Azure Cloud",
      namespace: "tenant-azure",
      boundary: "Azure VNet & AKS Boundary",
      themeClass: "azure-theme",
      badgeClass: "azure",
      strokeClass: "azure-stroke",
      nodes: [
        { title: "Azure VM", sub: "Worker Node" },
        { title: "App Service", sub: "Auth API" },
        { title: "Cosmos DB", sub: "State Store" },
      ],
    },
    {
      id: "T003",
      short: "GCP",
      title: "Tenant T003 — Google Cloud",
      namespace: "tenant-gcp",
      boundary: "GCP VPC & GKE Boundary",
      themeClass: "gcp-theme",
      badgeClass: "gcp",
      strokeClass: "gcp-stroke",
      nodes: [
        { title: "Compute Engine", sub: "Worker Node" },
        { title: "GKE Service", sub: "Worker Pod" },
        { title: "Cloud Spanner", sub: "State Store" },
      ],
    },
  ];

  const handleDownloadReport = () => {
    const payload = report || {
      generated_at: new Date().toISOString(),
      simulation: simState,
      stats,
      federated_rounds: rounds,
      confusion_matrix: confusionMatrix,
    };
    const blob = new Blob([JSON.stringify(payload, null, 2)], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `SHEN_Security_Report_${Date.now()}.json`;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  };

  return (
    <div className="shen-app">
      {themeTransition && (
        <div
          aria-hidden="true"
          className={`theme-transition-overlay theme-transition-${themeTransition.direction}`}
          key={themeTransition.id}
        >
          <div className="theme-transition-orb">
            <svg viewBox="0 0 64 64">
              <g className="theme-transition-sun">
                <circle cx="32" cy="32" r="10" />
                <path d="M32 5v7m0 40v7M5 32h7m40 0h7M12.9 12.9l5 5m28.2 28.2 5 5m0-38.2-5 5M17.9 46.1l-5 5" />
              </g>
              <g className="theme-transition-moon">
                <path d="M49 39A20 20 0 0 1 25 15a20 20 0 1 0 24 24Z" />
                <circle cx="46" cy="17" r="1.8" />
                <circle cx="53" cy="27" r="1.2" />
              </g>
            </svg>
          </div>
        </div>
      )}
      {/* SECTION 1: ENTERPRISE TOPBAR & NAVIGATION */}
      <header className="shen-header" id="overview">
        <div className="header-top-row">
          <div className="header-brand">
            <div className="brand-logo-row">
              <ShenMark className="header-mark" />
              <div className="brand-text">
                <h1>SHEN</h1>
                <span className="brand-subtitle">Secure Hybrid Environment Network · Multi-Cloud SOC</span>
              </div>
            </div>
          </div>

          <div className="header-right-controls">
            <div className="status-pill-group">
              <span className={`status-pill ${wsConnected ? "connected" : "disconnected"}`} title="Real-time WebSocket stream status">
                <span className="dot" />
                {wsConnected ? "Stream Live" : "Polling"}
              </span>
              <span className={`status-pill sim-${simState.status}`}>
                <span className="dot" />
                {simState.status.toUpperCase()}
              </span>
            </div>
            <a className="account-link" href="/login" aria-label="Open account sign-in">
              <svg aria-hidden="true" viewBox="0 0 24 24" fill="none">
                <circle cx="12" cy="8" r="3.5" />
                <path d="M4.5 20a7.5 7.5 0 0 1 15 0" />
              </svg>
              <span>Portal</span>
            </a>
            <button
              aria-label={`Switch to ${theme === "dark" ? "light" : "dark"} theme`}
              aria-pressed={theme === "light"}
              className="theme-toggle"
              onClick={handleThemeToggle}
              type="button"
            >
              <svg aria-hidden="true" className="theme-toggle-icon" viewBox="0 0 24 24" fill="none">
                {theme === "dark" ? (
                  <circle cx="12" cy="12" r="4" />
                ) : (
                  <path d="M20.5 15.5A8.5 8.5 0 0 1 8.5 3.5a8.5 8.5 0 1 0 12 12Z" />
                )}
                {theme === "dark" && (
                  <path d="M12 2v2m0 16v2M4.93 4.93l1.42 1.42m11.3 11.3 1.42 1.42M2 12h2m16 0h2M4.93 19.07l1.42-1.42m11.3-11.3 1.42-1.42" />
                )}
              </svg>
              <span>{theme === "dark" ? "Light" : "Dark"}</span>
            </button>
          </div>
        </div>

        <nav className="header-nav" aria-label="Primary dashboard navigation">
          {[
            ["overview", "Overview"],
            ["simulation", "Simulation"],
            ["clouds", "Multi-Cloud"],
            ["ai-detection", "AI Detection"],
            ["threat-intel", "Threat Intel"],
            ["attack-graph", "Attack Graph"],
            ["analytics", "Analytics"],
            ["reports", "Reports & Policy"],
            ["architecture", "Architecture"],
          ].map(([id, label]) => (
            <a
              key={id}
              href={`#${id}`}
              className={activeSection === id ? "active" : ""}
              onClick={() => setActiveSection(id)}
            >
              {label}
            </a>
          ))}
        </nav>
      </header>

      {apiError && (
        <div className="inline-error-banner" role="alert">
          <span>{apiError}</span>
          <button className="banner-retry-btn" onClick={loadInitialData}>Retry</button>
        </div>
      )}

      {/* SECTION 2: EXECUTIVE KPI STRIP */}
      <section className="kpi-section" aria-label="Executive security KPIs">
        <div className="kpi-card">
          <span className="kpi-label">Total Events</span>
          <div className="kpi-value">{totalEventsDisplay}</div>
          <span className="kpi-sub">
            {normalDisplay} normal · {suspiciousDisplay} suspicious
          </span>
        </div>
        <div className="kpi-card">
          <span className="kpi-label">Suspicious Detections</span>
          <div className="kpi-value red">{suspiciousDisplay}</div>
          <span className="kpi-sub">ThreatMLP Neural Inference</span>
        </div>
        <div className="kpi-card">
          <span className="kpi-label">Cross-Cloud Incidents</span>
          <div className="kpi-value purple">{stats?.total_incidents ?? incidents.length}</div>
          <span className="kpi-sub">300s sliding signature window</span>
        </div>
        <div className="kpi-card">
          <span className="kpi-label">Composite Risk</span>
          <div
            className={`kpi-value ${
              stats?.current_risk_level === "high"
                ? "red"
                : stats?.current_risk_level === "medium"
                  ? "amber"
                  : "green"
            }`}
          >
            {(stats?.current_risk_level || "LOW").toUpperCase()}
            <span className="kpi-value-unit"> {stats?.avg_risk_score ?? 0}/100</span>
          </div>
          <span className="kpi-sub">R = 0.5M + 0.3S + 0.2C</span>
        </div>
        <div className="kpi-card">
          <span className="kpi-label">Federated Learning</span>
          <div className="kpi-value gold">Round {stats?.latest_round ?? rounds.length}</div>
          <span className="kpi-sub">
            {latestFlRound
              ? `Acc ${(latestFlRound.global_accuracy * 100).toFixed(1)}% · F1 ${(latestFlRound.global_f1 * 100).toFixed(1)}%`
              : "Awaiting training round"}
          </span>
        </div>
      </section>

      {/* SECTION 3: STREAMLINED 6-STEP SIMULATION ENGINE */}
      <section className="section-container" id="simulation">
        <div className="section-title-row">
          <div>
            <h2>Autonomous Multi-Cloud Simulation</h2>
            <p className="section-desc">
              Execute the streamlined 6-stage SHEN pipeline driven strictly by backend telemetry across AWS, Azure, and GCP.
            </p>
          </div>
          <span className="section-badge">
            ACTIVE SCENARIO:{" "}
            {(simState.status === "running" || simState.status === "paused"
              ? simState.mode
              : simMode) === "attack_simulation"
              ? "ATTACK CAMPAIGN"
              : "NORMAL OPS"}
            {simState.session_id ? ` · ${simState.session_id}` : ""}
          </span>
        </div>

        {/* Simulation Control Bar */}
        <div className="sim-control-panel">
          <div className="control-group">
            <span className="control-label">Scenario</span>
            <button
              type="button"
              aria-pressed={simMode === "normal_operations"}
              className={`mode-btn ${simMode === "normal_operations" ? "active" : ""}`}
              onClick={() => {
                simModeRef.current = "normal_operations";
                setSimMode("normal_operations");
              }}
            >
              Normal Ops
            </button>
            <button
              type="button"
              aria-pressed={simMode === "attack_simulation"}
              className={`mode-btn ${simMode === "attack_simulation" ? "active" : ""}`}
              onClick={() => {
                simModeRef.current = "attack_simulation";
                setSimMode("attack_simulation");
              }}
            >
              Attack Campaign
            </button>
          </div>

          <div className="control-group">
            <span className="control-label">Events</span>
            {[12, 18, 30, 50].map((n) => (
              <button
                key={n}
                className={`speed-btn ${simMaxEvents === n ? "active" : ""}`}
                onClick={() => setSimMaxEvents(n)}
                disabled={isRunning}
              >
                {n}
              </button>
            ))}
          </div>

          <div className="control-group">
            <span className="control-label">Speed</span>
            {[0.5, 1.0, 2.0, 4.0].map((s) => (
              <button
                key={s}
                className={`speed-btn ${simSpeed === s ? "active" : ""}`}
                onClick={() => handleSpeedChange(s)}
              >
                {s}x
              </button>
            ))}
          </div>

          <div className="control-actions">
            {isRunning ? (
              <button className="action-btn pause" onClick={handlePauseSim}>Pause</button>
            ) : simState.status === "paused" ? (
              <button className="action-btn resume" onClick={handleResumeSim}>Resume</button>
            ) : (
              <button className="action-btn start" onClick={handleStartSim} disabled={simBusy}>
                {simBusy ? "Starting..." : "Start Simulation"}
              </button>
            )}
            <button
              className="action-btn stop"
              onClick={handleStopSim}
              disabled={simState.status === "idle" || simState.status === "completed"}
            >
              Stop
            </button>
            <button className="action-btn reset" onClick={handleResetSim}>
              Reset
            </button>
          </div>
        </div>

        {/* 6-Step Progress Stepper */}
        <div className="sim-stepper-card">
          <div className="sim-progress-header">
            <div className="sim-progress-status">
              <span className="sim-step-tag">
                {currentStep > 0 ? `STEP ${currentStep} OF 6` : "STANDBY"}
              </span>
              <strong>{simState.workflow_label || "Idle — Ready to Simulate"}</strong>
              {simState.active_tenant && isRunning && (
                <span className={`tenant-mini-badge ${simState.active_tenant.toLowerCase()}`}>
                  Active: {simState.active_tenant}
                </span>
              )}
              {simState.fl_status === "training" && (
                <span className="fl-status-pill">FedAvg training...</span>
              )}
            </div>
            <span className="sim-progress-counter">
              {simState.total_events} / {simState.max_events ?? simMaxEvents} events ({progressPct}%)
            </span>
          </div>

          <div className="sim-progress-track" role="progressbar" aria-valuenow={progressPct} aria-valuemin={0} aria-valuemax={100}>
            <div className="sim-progress-fill" style={{ width: `${progressPct}%` }} />
          </div>

          <div className="six-step-grid">
            {SIMULATION_WORKFLOW_STEPS.map((item) => {
              const isCompleted = simState.status === "completed" || currentStep > item.step;
              const isActive = currentStep === item.step && simState.status !== "completed" && simState.status !== "idle";
              return (
                <div
                  key={item.step}
                  className={`workflow-step-item ${isActive ? "is-active" : ""} ${isCompleted ? "is-done" : ""}`}
                >
                  <div className="workflow-step-num">{isCompleted ? "✓" : item.step}</div>
                  <div className="workflow-step-text">
                    <span className="workflow-step-title">{item.label}</span>
                    <span className="workflow-step-desc">{item.desc}</span>
                  </div>
                </div>
              );
            })}
          </div>
        </div>

        {/* Live Pipeline Strip + Chronological Timeline */}
        <div className="pipeline-timeline-grid">
          <div className="request-flow-canvas">
            <div className="panel-mini-header">
              <span>Detection Pipeline Stages</span>
              <span className="legend-compact">
                <span className="leg-item"><span className="leg-dot gold" /> Active Stage</span>
                <span className="leg-item"><span className="leg-dot purple" /> FedAvg</span>
              </span>
            </div>
            <div className="flow-pipeline-nodes">
              {PIPELINE_STAGES.map((stage, idx) => (
                <React.Fragment key={stage.id}>
                  <div className={`flow-node ${activeStage === stage.id ? "active-glow" : ""}`}>
                    <div className="node-icon"><FlowIcon type={stage.icon} /></div>
                    <div className="node-name">{stage.name}</div>
                    <div className="node-sub">{stage.sub}</div>
                  </div>
                  {idx < PIPELINE_STAGES.length - 1 && <div className="flow-arrow" aria-hidden="true">›</div>}
                </React.Fragment>
              ))}
            </div>
          </div>

          <div className="live-timeline-card">
            <div className="panel-mini-header">
              <span>Simulation Timeline</span>
              <span className="timeline-count">{timelineItems.length} milestones</span>
            </div>
            <div className="timeline-scroll">
              {timelineItems.length === 0 ? (
                <div className="empty-state-compact">Start a simulation to record live workflow milestones.</div>
              ) : (
                timelineItems.slice(0, 12).map((item, idx) => (
                  <div key={`${item.id}-${idx}`} className={`timeline-entry sev-${item.severity}`}>
                    <span className="timeline-dot" />
                    <div className="timeline-body">
                      <div className="timeline-top">
                        <strong>{item.title}</strong>
                        <span className="timeline-time">
                          {item.timestamp ? new Date(item.timestamp).toLocaleTimeString() : ""}
                        </span>
                      </div>
                      <p>{item.description}</p>
                    </div>
                  </div>
                ))
              )}
            </div>
          </div>
        </div>
      </section>

      {/* SECTION 4: THREE INDEPENDENT CLOUD ENVIRONMENTS */}
      <section className="section-container" id="clouds">
        <div className="section-title-row">
          <div>
            <h2>Multi-Cloud Tenant Architecture</h2>
            <p className="section-desc">
              Simulated AWS, Azure, and GCP boundaries keep raw telemetry local; animations reflect real active backend events.
            </p>
          </div>
          <span className="section-badge">
            {isRunning ? "Live Telemetry Active" : "Idle — Standby"}
          </span>
        </div>

        <div className="clouds-grid">
          {tenantCards.map((card) => {
            const tenantData = tenants.find((t) => t.tenant_id === card.id);
            const isTenantActive = isRunning && simState.active_tenant === card.id;
            const isThreatening = lastThreatTenant === card.id && isRunning;
            const hasCrossCloudHit = incidents.some((inc) => (inc.tenant_ids || []).includes(card.id));

            return (
              <div
                key={card.id}
                className={`cloud-card ${card.themeClass} ${isTenantActive ? "is-active-cloud" : ""} ${
                  isThreatening ? "is-threat-cloud" : ""
                }`}
              >
                <div className="cloud-header">
                  <div className="cloud-title-group">
                    <span className={`cloud-provider-pill ${card.badgeClass}`}>{card.short}</span>
                    <h3>{card.title}</h3>
                  </div>
                  <div className="cloud-badges-right">
                    {hasCrossCloudHit && <span className="cross-hit-badge">Incident Linked</span>}
                    <span className={`tenant-badge ${card.badgeClass}`}>{card.namespace}</span>
                  </div>
                </div>

                <div className="cloud-architecture-diagram">
                  <svg viewBox="0 0 400 176" className="cloud-svg" role="img" aria-label={`${card.title} architecture diagram`}>
                    <rect x="10" y="10" width="380" height="156" rx="10" className={`svg-boundary ${card.strokeClass}`} />
                    <text x="24" y="30" className="svg-label">{card.boundary}</text>

                    <rect x="28" y="50" width="88" height="44" rx="6" className="svg-node" />
                    <text x="72" y="70" className="svg-node-text" textAnchor="middle">{card.nodes[0].title}</text>
                    <text x="72" y="84" className="svg-node-sub" textAnchor="middle">{card.nodes[0].sub}</text>

                    <rect x="148" y="50" width="104" height="44" rx="6" className="svg-node" />
                    <text x="200" y="70" className="svg-node-text" textAnchor="middle">{card.nodes[1].title}</text>
                    <text x="200" y="84" className="svg-node-sub" textAnchor="middle">{card.nodes[1].sub}</text>

                    <rect x="284" y="50" width="88" height="44" rx="6" className="svg-node" />
                    <text x="328" y="70" className="svg-node-text" textAnchor="middle">{card.nodes[2].title}</text>
                    <text x="328" y="84" className="svg-node-sub" textAnchor="middle">{card.nodes[2].sub}</text>

                    <rect x="64" y="114" width="120" height="36" rx="6" className="svg-sensor-node" />
                    <text x="124" y="131" className="svg-node-text" textAnchor="middle">Falco eBPF Probe</text>
                    <text x="124" y="143" className="svg-node-sub" textAnchor="middle">
                      {tenantData?.sensor_status || "monitoring"}
                    </text>

                    <rect x="216" y="114" width="120" height="36" rx="6" className="svg-fl-node" />
                    <text x="276" y="131" className="svg-node-text" textAnchor="middle">Tenant-Local FL</text>
                    <text x="276" y="143" className="svg-node-sub" textAnchor="middle">Client: {card.id}</text>

                    <line x1="116" y1="72" x2="148" y2="72" className="svg-line" />
                    <line x1="252" y1="72" x2="284" y2="72" className="svg-line" />
                    <line x1="200" y1="94" x2="124" y2="114" className="svg-line" />
                    <line x1="200" y1="94" x2="276" y2="114" className="svg-line" />

                    {/* Animations strictly bound to real backend simulation state */}
                    <PacketTrack d="M116 72H148" active={isTenantActive} suspicious={isThreatening} />
                    <PacketTrack d="M252 72H284" active={isTenantActive} suspicious={isThreatening} delay={0.18} />
                    <PacketTrack d="M200 94L124 114" active={isTenantActive} suspicious={isThreatening} delay={0.32} />
                    <PacketTrack d="M200 94L276 114" active={isRunning && simState.fl_status === "training"} delay={0.2} />
                  </svg>
                </div>

                <div className="cloud-metrics-grid">
                  <div className="cm-item">
                    <span className="cm-label">Requests</span>
                    <span className="cm-val">{tenantData?.requests_processed ?? 0}</span>
                  </div>
                  <div className="cm-item">
                    <span className="cm-label">Normal</span>
                    <span className="cm-val green">{tenantData?.normal_events ?? 0}</span>
                  </div>
                  <div className="cm-item">
                    <span className="cm-label">Suspicious</span>
                    <span className="cm-val red">{tenantData?.suspicious_events ?? 0}</span>
                  </div>
                  <div className="cm-item">
                    <span className="cm-label">Sensor</span>
                    <span className="cm-val tenant-status">{tenantData?.sensor_status || "monitoring"}</span>
                  </div>
                </div>
              </div>
            );
          })}
        </div>
      </section>

      {/* SECTION 5: AI ANALYSIS & LIVE EVENT STREAM */}
      <section className="section-container" id="ai-detection">
        <div className="section-title-row">
          <div>
            <h2>AI Threat Analysis & Live Event Stream</h2>
            <p className="section-desc">
              Inspect ThreatMLP probability outputs, canonical 8-feature vectors, and feature attributions alongside live alerts.
            </p>
          </div>
          <span className="section-badge">Dual-Pane Inspection</span>
        </div>

        <div className="dual-pane-grid">
          <div className="ai-analysis-card">
            <div className="card-header-styled">
              <h3>ThreatMLP Neural Inference</h3>
              <span className="model-tag">{currentAnalysis?.model_name || "ThreatMLP"}</span>
            </div>

            {currentAnalysis ? (
              <div className="ai-analysis-body">
                <div className="detection-outcome-row">
                  <div>
                    <span className="detection-label">Triggered Rule</span>
                    <h4 className="detection-rule">{currentAnalysis.rule}</h4>
                    <div className="detection-meta-row">
                      <span className={`tenant-mini-badge ${currentAnalysis.tenant_id.toLowerCase()}`}>
                        {currentAnalysis.tenant_id}
                      </span>
                      <span className="detection-risk-inline">Risk: {currentAnalysis.risk_score}/100 ({currentAnalysis.severity.toUpperCase()})</span>
                      {currentAnalysis.correlated && (
                        <span className="corr-pill">Cross-Cloud Correlated</span>
                      )}
                      {currentAnalysis.mitreUrl && currentAnalysis.intel ? (
                        <a
                          href={currentAnalysis.mitreUrl}
                          target="_blank"
                          rel="noopener noreferrer"
                          className="tech-id-link mitre-inline-pill"
                          title={currentAnalysis.intel.technique_name || currentAnalysis.intel.technique_id}
                        >
                          {currentAnalysis.intel.technique_id} ↗
                        </a>
                      ) : currentAnalysis.isSuspicious ? (
                        <a
                          href={MITRE_TECHNIQUES_BROWSE}
                          target="_blank"
                          rel="noopener noreferrer"
                          className="mitre-browse-link mitre-inline-pill"
                        >
                          ATT&CK not mapped ↗
                        </a>
                      ) : null}
                    </div>
                    {currentAnalysis.sources.length > 0 && (
                      <div className="detection-sources-row">
                        <span className="ds-label">Sources:</span>
                        {currentAnalysis.sources.map((src) => (
                          <span key={`${src.source}-${src.status}`} className="ds-pill" title={src.detail}>
                            {src.source}
                          </span>
                        ))}
                      </div>
                    )}
                  </div>
                  <div className={`prediction-badge ${currentAnalysis.isSuspicious ? "badge-suspicious" : "badge-normal"}`}>
                    {currentAnalysis.classificationLabel}
                  </div>
                </div>

                <div className="prob-meter-group">
                  <div className="prob-bar-row">
                    <div className="prob-label-row">
                      <span>Normal Probability</span>
                      <strong>{currentAnalysis.normalProb}%</strong>
                    </div>
                    <div className="bar-track">
                      <div className="bar-fill green" style={{ width: `${currentAnalysis.normalProb}%` }} />
                    </div>
                  </div>
                  <div className="prob-bar-row">
                    <div className="prob-label-row">
                      <span>Suspicious Probability</span>
                      <strong>{currentAnalysis.suspiciousProb}%</strong>
                    </div>
                    <div className="bar-track">
                      <div className="bar-fill red" style={{ width: `${currentAnalysis.suspiciousProb}%` }} />
                    </div>
                  </div>
                </div>

                {currentAnalysis.features.length > 0 && (
                  <div className="features-inspection-box">
                    <h5>Canonical 8-Feature Vector</h5>
                    <div className="features-chips-grid">
                      {FEATURE_NAMES.map((name, idx) => (
                        <div key={name} className="feature-chip">
                          <span className="f-name">{name}</span>
                          <span className="f-val">{currentAnalysis.features[idx] ?? "—"}</span>
                        </div>
                      ))}
                    </div>
                  </div>
                )}

                {currentAnalysis.explanation && (
                  <div className="explainability-box">
                    <h5>Feature Attribution & Rationale</h5>
                    <p className="explain-summary">{currentAnalysis.explanation.summary}</p>
                    {currentAnalysis.explanation.top_factors && currentAnalysis.explanation.top_factors.length > 0 && (
                      <div className="explain-factors-list">
                        {currentAnalysis.explanation.top_factors.map((f) => (
                          <div key={f.friendly_name} className="factor-row">
                            <span className="factor-name">{f.friendly_name}</span>
                            <div className="factor-bar-track">
                              <div className="factor-bar-fill" style={{ width: `${Math.min(100, f.contribution_pct)}%` }} />
                            </div>
                            <span className="factor-pct">+{f.contribution_pct.toFixed(1)}%</span>
                          </div>
                        ))}
                      </div>
                    )}
                    {currentAnalysis.structured && (
                      <div className="structured-explain-grid">
                        {currentAnalysis.structured.what_was_unusual && (
                          <div className="se-item">
                            <span className="se-label">Behavioral Baseline</span>
                            <p className="se-text">{currentAnalysis.structured.what_was_unusual}</p>
                          </div>
                        )}
                        {currentAnalysis.structured.why_analyst_should_care && (
                          <div className="se-item">
                            <span className="se-label">Impact</span>
                            <p className="se-text">{currentAnalysis.structured.why_analyst_should_care}</p>
                          </div>
                        )}
                        {currentAnalysis.structured.recommended_next_steps && currentAnalysis.structured.recommended_next_steps.length > 0 && (
                          <div className="se-item">
                            <span className="se-label">Next Steps</span>
                            <ul className="se-steps">
                              {currentAnalysis.structured.recommended_next_steps.slice(0, 2).map((step, i) => (
                                <li key={i}>{step}</li>
                              ))}
                            </ul>
                          </div>
                        )}
                      </div>
                    )}
                  </div>
                )}
              </div>
            ) : (
              <div className="empty-state">
                <p>No alert selected yet. Start a simulation or select a row from the event stream.</p>
              </div>
            )}
          </div>

          <div className="live-log-card">
            <div className="card-header-styled">
              <h3>Security Alert Stream</h3>
              <span className="event-count-badge">{filteredEvents.length} Alerts</span>
            </div>

            <div className="log-filter-bar">
              <input
                type="text"
                placeholder="Search rule or tenant..."
                className="log-search-input"
                value={searchQuery}
                onChange={(e) => setSearchQuery(e.target.value)}
              />
              <select className="log-select" value={tenantFilter} onChange={(e) => setTenantFilter(e.target.value)}>
                <option value="all">All Clouds</option>
                <option value="t001">AWS (T001)</option>
                <option value="t002">Azure (T002)</option>
                <option value="t003">GCP (T003)</option>
              </select>
              <select className="log-select" value={classFilter} onChange={(e) => setClassFilter(e.target.value)}>
                <option value="all">All Classes</option>
                <option value="suspicious">Suspicious</option>
                <option value="normal">Normal</option>
              </select>
              <select className="log-select" value={severityFilter} onChange={(e) => setSeverityFilter(e.target.value)}>
                <option value="all">All Severities</option>
                <option value="high">High Risk</option>
                <option value="medium">Medium</option>
                <option value="low">Low</option>
              </select>
            </div>

            <div className="table-wrapper">
              <table className="log-table">
                <thead>
                  <tr>
                    <th>ID</th>
                    <th>Cloud</th>
                    <th>Rule Trigger</th>
                    <th>Severity</th>
                    <th>Risk</th>
                    <th>Prob</th>
                    <th></th>
                  </tr>
                </thead>
                <tbody>
                  {filteredEvents.length > 0 ? (
                    filteredEvents.map((a) => (
                      <tr
                        key={a.alert_id}
                        className={`table-row ${selectedEvent?.alert_id === a.alert_id ? "selected-row" : ""}`}
                        onClick={() => setSelectedEvent(a)}
                      >
                        <td className="mono-cell">#{a.alert_id}</td>
                        <td>
                          <span className={`tenant-mini-badge ${a.tenant_id.toLowerCase()}`}>{a.tenant_id}</span>
                        </td>
                        <td className="rule-cell">
                          <div>{a.details?.rule || a.event_type}</div>
                          <div className="rule-sub-tags">
                            {a.details?.detection_sources && a.details.detection_sources.length > 0 && (
                              <span className="table-src-tag">
                                {a.details.detection_sources.map((s) => s.source.replace(" Engine", "").replace(" Correlation", "")).join(" · ")}
                              </span>
                            )}
                            {a.details?.threat_intel?.is_mapped && safeMitreUrl(a.details.threat_intel.technique_id, a.details.threat_intel.technique_url) && (
                              <a
                                href={safeMitreUrl(a.details.threat_intel.technique_id, a.details.threat_intel.technique_url)!}
                                target="_blank"
                                rel="noopener noreferrer"
                                className="tech-id-link table-mitre-link"
                                onClick={(e) => e.stopPropagation()}
                              >
                                {a.details.threat_intel.technique_id} ↗
                              </a>
                            )}
                          </div>
                        </td>
                        <td>
                          <span className={`severity-tag ${a.severity}`}>{a.severity.toUpperCase()}</span>
                        </td>
                        <td className="mono-cell">
                          <span className={`score-badge ${a.risk_score >= 70 ? "high" : a.risk_score >= 30 ? "med" : "low"}`}>
                            {a.risk_score}
                          </span>
                        </td>
                        <td className="mono-cell">{a.ml_confidence}%</td>
                        <td>
                          <button
                            className="inspect-btn"
                            onClick={(e) => {
                              e.stopPropagation();
                              setSelectedEvent(a);
                              setInspectedAlert(a);
                            }}
                          >
                            Inspect
                          </button>
                        </td>
                      </tr>
                    ))
                  ) : (
                    <tr>
                      <td colSpan={7} className="no-events">
                        No alerts match the current filter criteria.
                      </td>
                    </tr>
                  )}
                </tbody>
              </table>
            </div>
          </div>
        </div>
      </section>

      {/* SECTION 6: THREAT INTELLIGENCE ENGINE */}
      <Suspense fallback={<div className="section-container"><p className="section-desc">Loading Threat Intelligence...</p></div>}>
        <ThreatIntelligenceView
          apiBase={API_BASE}
          onSelectEvent={handleSelectEventById}
          liveTrigger={liveIntelTrigger}
        />
      </Suspense>

      {/* SECTION 7: CROSS-CLOUD ATTACK GRAPH */}
      <Suspense fallback={<div className="section-container"><p className="section-desc">Loading Attack Graph...</p></div>}>
        <AttackGraphView
          apiBase={API_BASE}
          onSelectEvent={handleSelectEventById}
          liveTrigger={liveIntelTrigger}
        />
      </Suspense>

      {/* SECTION 8: SECURITY ANALYTICS & FEDERATED LEARNING */}
      <section className="section-container" id="analytics">
        <div className="section-title-row">
          <div>
            <h2>Security Analytics & Federated Learning</h2>
            <p className="section-desc">
              Live telemetry charts, weighted FedAvg round convergence, and genuine confusion matrix computed from ground-truth session labels.
            </p>
          </div>
          <button
            className="pill-btn active"
            onClick={handleRunFlRound}
            disabled={flRunning}
          >
            {flRunning ? "Running FedAvg..." : "Run FL Round"}
          </button>
        </div>

        {flMessage && <div className="inline-notice-banner">{flMessage}</div>}

        <div className="charts-grid">
          <div className="chart-card">
            <h4>Multi-Cloud Event Activity (Normal vs. Suspicious)</h4>
            <ResponsiveContainer width="100%" height={230}>
              <BarChart data={cloudActivityData}>
                <CartesianGrid strokeDasharray="3 3" stroke="var(--border-color)" />
                <XAxis dataKey="name" stroke="#768196" fontSize={12} />
                <YAxis stroke="#768196" fontSize={12} allowDecimals={false} />
                <Tooltip contentStyle={CHART_TOOLTIP_STYLE} />
                <Legend wrapperStyle={{ fontSize: "12px" }} />
                <Bar dataKey="normal" name="Normal" fill="#34b88a" radius={[4, 4, 0, 0]} />
                <Bar dataKey="suspicious" name="Suspicious" fill="#df5360" radius={[4, 4, 0, 0]} />
              </BarChart>
            </ResponsiveContainer>
          </div>

          <div className="chart-card">
            <h4>Suspicious Distribution by Cloud</h4>
            {threatPieData.length > 0 ? (
              <ResponsiveContainer width="100%" height={230}>
                <PieChart>
                  <Pie
                    data={threatPieData}
                    dataKey="value"
                    nameKey="name"
                    cx="50%"
                    cy="50%"
                    innerRadius={45}
                    outerRadius={78}
                    paddingAngle={2}
                  >
                    {threatPieData.map((tenant) => (
                      <Cell key={tenant.tenant_id} fill={TENANT_COLORS[tenant.tenant_id] ?? "#768196"} />
                    ))}
                  </Pie>
                  <Tooltip contentStyle={CHART_TOOLTIP_STYLE} />
                  <Legend wrapperStyle={{ fontSize: "12px" }} />
                </PieChart>
              </ResponsiveContainer>
            ) : (
              <div className="chart-empty-state">
                No suspicious detections recorded yet. Run an Attack Campaign to populate cloud distribution.
              </div>
            )}
          </div>

          <div className="chart-card">
            <h4>Federated Learning Convergence (Weighted FedAvg)</h4>
            {rounds.length > 0 ? (
              <ResponsiveContainer width="100%" height={230}>
                <LineChart data={rounds}>
                  <CartesianGrid strokeDasharray="3 3" stroke="var(--border-color)" />
                  <XAxis dataKey="round_id" stroke="#768196" fontSize={12} tickFormatter={(v) => `R${v}`} />
                  <YAxis stroke="#768196" fontSize={12} domain={[0, 1]} tickFormatter={(v) => `${Math.round(v * 100)}%`} />
                  <Tooltip
                    contentStyle={CHART_TOOLTIP_STYLE}
                    formatter={(value: number) => `${(value * 100).toFixed(2)}%`}
                  />
                  <Legend wrapperStyle={{ fontSize: "12px" }} />
                  <Line type="monotone" dataKey="global_accuracy" name="Global Accuracy" stroke="#d4a84f" strokeWidth={2} dot={{ r: 4 }} />
                  <Line type="monotone" dataKey="global_f1" name="Global F1-Score" stroke="#9b87d6" strokeWidth={2} dot={{ r: 4 }} />
                </LineChart>
              </ResponsiveContainer>
            ) : (
              <div className="chart-empty-state">
                No completed FedAvg rounds yet. Run a simulation or click "Run FL Round" once events exist.
              </div>
            )}
          </div>

          <div className="chart-card">
            <div className="chart-card-head">
              <h4>Session Confusion Matrix (Live DB)</h4>
              {cmSummary.accuracy !== null && (
                <span className="cm-mini-meta">
                  Acc {(cmSummary.accuracy * 100).toFixed(1)}% · F1 {(cmSummary.f1! * 100).toFixed(1)}%
                </span>
              )}
            </div>
            <div className="cm-matrix-grid">
              <div className="cm-cell tp">
                <span className="cm-label">True Positive (TP)</span>
                <span className="cm-number">{confusionMatrix.tp}</span>
                <span className="cm-sub">Suspicious flagged</span>
              </div>
              <div className="cm-cell fp">
                <span className="cm-label">False Positive (FP)</span>
                <span className="cm-number">{confusionMatrix.fp}</span>
                <span className="cm-sub">Normal falsely flagged</span>
              </div>
              <div className="cm-cell fn">
                <span className="cm-label">False Negative (FN)</span>
                <span className="cm-number">{confusionMatrix.fn}</span>
                <span className="cm-sub">Threat missed</span>
              </div>
              <div className="cm-cell tn">
                <span className="cm-label">True Negative (TN)</span>
                <span className="cm-number">{confusionMatrix.tn}</span>
                <span className="cm-sub">Normal cleared</span>
              </div>
            </div>
          </div>
        </div>
      </section>

      {/* SECTION 9: FINAL SECURITY REPORT & ENFORCEMENT APPROVAL GATE */}
      <section className="section-container" id="reports">
        <div className="section-title-row">
          <div>
            <h2>Security Report & Adaptive Enforcement</h2>
            <p className="section-desc">
              Review the final simulation security assessment and approve or reject Calico NetworkPolicy proposals.
            </p>
          </div>
          <span className="section-badge">Administrator Approval Gate</span>
        </div>

        {actionMessage && <div className="toast-notification" role="status">{actionMessage}</div>}

        <div className="reports-layout-grid">
          <div className="report-summary-card">
            <div className="report-title-line">
              <h3><ShenMark className="inline-mark" /> Final Security Assessment</h3>
              <span className={`severity-tag ${(report?.overall_threat_level || stats?.current_risk_level || "low").toLowerCase()}`}>
                {(report?.overall_threat_level || stats?.current_risk_level || "LOW").toUpperCase()}
              </span>
            </div>

            <p className="report-lead">
              {report && (
                <strong>
                  SCENARIO: {report.scenario_label || (report.mode === "attack_simulation" ? "ATTACK CAMPAIGN" : "NORMAL OPS")} —{" "}
                </strong>
              )}
              {report?.security_assessment ||
                "Run a simulation to generate a complete cloud-wise breakdown, federated learning status, and final assessment."}
            </p>

            <div className="report-stats-grid">
              <div className="rs-item">
                <span className="rs-label">Total Events</span>
                <span className="rs-val">{report?.total_events ?? totalEventsDisplay}</span>
              </div>
              <div className="rs-item">
                <span className="rs-label">Normal</span>
                <span className="rs-val green">{report?.normal_events ?? normalDisplay}</span>
              </div>
              <div className="rs-item">
                <span className="rs-label">Suspicious</span>
                <span className="rs-val red">{report?.suspicious_events ?? suspiciousDisplay}</span>
              </div>
              <div className="rs-item">
                <span className="rs-label">Incidents</span>
                <span className="rs-val amber">{report?.total_incidents ?? stats?.total_incidents ?? incidents.length}</span>
              </div>
            </div>

            {report?.cloud_breakdown && (
              <div className="report-cloud-table">
                <div className="rct-head">
                  <span>Cloud</span>
                  <span>Total</span>
                  <span>Normal</span>
                  <span>Suspicious</span>
                  <span>Ratio</span>
                </div>
                {Object.entries(report.cloud_breakdown).map(([tid, info]) => (
                  <div key={tid} className="rct-row">
                    <span className={`tenant-mini-badge ${tid.toLowerCase()}`}>{tid}</span>
                    <span className="mono-cell">{info.requests_processed}</span>
                    <span className="mono-cell green">{info.normal_events}</span>
                    <span className="mono-cell red">{info.suspicious_events}</span>
                    <span className="mono-cell">{info.threat_ratio}%</span>
                  </div>
                ))}
              </div>
            )}

            {report && (
              <div className="report-fl-note">
                <strong>Federated Learning:</strong>{" "}
                {report.federated_rounds_completed > 0 && report.latest_model_accuracy !== null
                  ? `${report.federated_rounds_completed} round(s) completed · Latest Accuracy ${(report.latest_model_accuracy * 100).toFixed(2)}%${
                      report.latest_model_f1 != null ? ` · F1 ${(report.latest_model_f1 * 100).toFixed(2)}%` : ""
                    }`
                  : "No completed FedAvg round recorded yet for this session."}
              </div>
            )}

            {report?.recommendation && (
              <div className="report-recommendation">
                <strong>Recommendation:</strong> {report.recommendation}
              </div>
            )}

            <div className="report-actions-row">
              <button className="report-download-btn" onClick={handleDownloadReport}>
                Download JSON Report
              </button>
              <button className="report-download-btn secondary" onClick={() => window.print()}>
                Print / Export PDF
              </button>
            </div>
          </div>

          <div className="enforcement-card">
            <div className="report-title-line">
              <h3><ShenMark className="inline-mark" /> Policy Approval Queue</h3>
              <span className="event-count-badge">{stats?.pending_approvals ?? responses.filter((r) => r.status === "pending").length} Pending</span>
            </div>
            <p className="enforcement-lead">
              Quarantine and egress-restriction NetworkPolicies remain gated behind explicit administrator approval. No destructive isolation is applied automatically.
            </p>

            <div className="responses-list">
              {responses.length > 0 ? (
                responses.map((r) => (
                  <div key={r.action_id} className={`action-item ${r.status}`}>
                    <div className="action-info">
                      <div className="action-title-row">
                        <span className="action-id">Action #{r.action_id}</span>
                        <span className={`tenant-mini-badge ${r.tenant_id.toLowerCase()}`}>{r.tenant_id}</span>
                        <span className={`status-tag ${r.status}`}>{r.status.toUpperCase()}</span>
                      </div>
                      <p className="action-desc">
                        Alert #{r.alert_id} · Policy: <strong>{r.action}</strong>
                        {r.approved_by ? ` · by ${r.approved_by}` : ""}
                      </p>
                    </div>

                    <div className="action-btn-group">
                      {r.policy_yaml && (
                        <button className="view-yaml-btn" onClick={() => setSelectedPolicyYaml(r.policy_yaml || null)}>
                          YAML
                        </button>
                      )}
                      {r.status === "pending" && (
                        <>
                          <button className="approve-btn" onClick={() => handleApproveAction(r.action_id)}>
                            Approve
                          </button>
                          <button className="reject-btn" onClick={() => handleRejectAction(r.action_id)}>
                            Reject
                          </button>
                        </>
                      )}
                    </div>
                  </div>
                ))
              ) : (
                <p className="no-actions">No adaptive NetworkPolicy actions currently queued.</p>
              )}
            </div>
          </div>
        </div>
      </section>

      {/* SECTION 10: COMPLETE SHEN ARCHITECTURE FLOW DIAGRAM */}
      <section className={`section-container ${archZoomed ? "architecture-section-zoomed" : ""}`} id="architecture">
        <div className="section-title-row">
          <div>
            <h2>End-to-End SHEN Architecture</h2>
            <p className="section-desc">
              Telemetry flow from isolated cloud tenants through feature extraction, ThreatMLP inference, federated aggregation, correlation, and approval-gated enforcement.
            </p>
          </div>
          <span className="section-badge">System Blueprint</span>
        </div>

        <div className={`architecture-diagram-container ${archZoomed ? "zoomed" : ""}`}>
          <div className="arch-controls-bar">
            <div className="arch-controls-actions">
              <button
                type="button"
                className="zoom-toggle-btn tour-toggle-btn"
                aria-pressed={architectureTourStep !== null}
                onClick={() => setArchitectureTourStep(architectureTourStep === null ? 0 : null)}
              >
                {architectureTourStep === null ? "Start Walkthrough" : "Stop Walkthrough"}
              </button>
              <button className="zoom-toggle-btn" onClick={() => setArchZoomed(!archZoomed)}>
                {archZoomed ? "Exit Fullscreen" : "Expand"}
              </button>
            </div>
          </div>

          {architectureTourStep !== null && (
            <div className="architecture-tour-panel" role="status" aria-live="polite">
              <span className="architecture-tour-progress">
                Stage {architectureTourStep + 1} of {ARCHITECTURE_TOUR_STEPS.length}
              </span>
              <strong>{ARCHITECTURE_TOUR_STEPS[architectureTourStep].title}</strong>
              <p>{ARCHITECTURE_TOUR_STEPS[architectureTourStep].description}</p>
            </div>
          )}

          <svg viewBox="0 0 1000 440" className="arch-full-svg">
            <rect x="20" y="30" width="130" height="86" rx="8" className={`arch-box ${architectureTourStep === 0 ? "tour-active" : ""}`} />
            <text x="85" y="60" className="arch-title" textAnchor="middle">AWS T001</text>
            <text x="85" y="80" className="arch-sub" textAnchor="middle">tenant-aws</text>
            <text x="85" y="98" className="arch-sub" textAnchor="middle">Local Telemetry</text>

            <rect x="20" y="140" width="130" height="86" rx="8" className={`arch-box ${architectureTourStep === 0 ? "tour-active" : ""}`} />
            <text x="85" y="170" className="arch-title" textAnchor="middle">Azure T002</text>
            <text x="85" y="190" className="arch-sub" textAnchor="middle">tenant-azure</text>
            <text x="85" y="208" className="arch-sub" textAnchor="middle">Local Telemetry</text>

            <rect x="20" y="250" width="130" height="86" rx="8" className={`arch-box ${architectureTourStep === 0 ? "tour-active" : ""}`} />
            <text x="85" y="280" className="arch-title" textAnchor="middle">GCP T003</text>
            <text x="85" y="300" className="arch-sub" textAnchor="middle">tenant-gcp</text>
            <text x="85" y="318" className="arch-sub" textAnchor="middle">Local Telemetry</text>

            <rect x="180" y="130" width="120" height="108" rx="8" className={`arch-box ${architectureTourStep === 1 ? "tour-active" : ""}`} />
            <text x="240" y="165" className="arch-title" textAnchor="middle">Falco Collector</text>
            <text x="240" y="185" className="arch-sub" textAnchor="middle">eBPF + Webhook</text>
            <text x="240" y="205" className="arch-sub" textAnchor="middle">/api/events/ingest</text>

            <rect x="330" y="130" width="130" height="108" rx="8" className={`arch-box ${architectureTourStep === 2 ? "tour-active" : ""}`} />
            <text x="395" y="162" className="arch-title" textAnchor="middle">Feature Extract</text>
            <text x="395" y="182" className="arch-sub" textAnchor="middle">8 float32 Inputs</text>
            <text x="395" y="202" className="arch-sub" textAnchor="middle">ToN-IoT · CIC-IDS</text>

            <rect x="490" y="120" width="140" height="128" rx="8" className={`arch-box highlight-box ${architectureTourStep === 3 ? "tour-active" : ""}`} />
            <text x="560" y="152" className="arch-title" textAnchor="middle">ThreatMLP</text>
            <text x="560" y="172" className="arch-sub" textAnchor="middle">8 → 64 → 32 → 2</text>
            <text x="560" y="192" className="arch-sub" textAnchor="middle">ReLU · Dropout(0.2)</text>
            <text x="560" y="212" className="arch-sub" textAnchor="middle">Feature Attribution</text>

            <rect x="490" y="295" width="140" height="100" rx="8" className={`arch-box fl-box ${architectureTourStep === 4 ? "tour-active" : ""}`} />
            <text x="560" y="325" className="arch-title" textAnchor="middle">FedAvg Coordinator</text>
            <text x="560" y="345" className="arch-sub" textAnchor="middle">Weights Only</text>
            <text x="560" y="366" className="arch-formula" textAnchor="middle">W = Σ (n_k / N) W_k</text>

            <rect x="660" y="120" width="140" height="128" rx="8" className={`arch-box ${architectureTourStep === 5 ? "tour-active" : ""}`} />
            <text x="730" y="152" className="arch-title" textAnchor="middle">Risk & Intel</text>
            <text x="730" y="174" className="arch-formula" textAnchor="middle">R = 0.5M+0.3S+0.2C</text>
            <text x="730" y="195" className="arch-sub" textAnchor="middle">300s Cross-Cloud</text>
            <text x="730" y="215" className="arch-sub" textAnchor="middle">MITRE · Graph</text>

            <rect x="830" y="120" width="140" height="128" rx="8" className={`arch-box ${architectureTourStep === 6 ? "tour-active" : ""}`} />
            <text x="900" y="152" className="arch-title" textAnchor="middle">Admin Gate</text>
            <text x="900" y="172" className="arch-sub" textAnchor="middle">Calico NetPolicy</text>
            <text x="900" y="192" className="arch-sub" textAnchor="middle">Adaptive Isolation</text>
            <text x="900" y="212" className="arch-sub" textAnchor="middle">Approve / Reject</text>

            <path d="M 150 73 L 180 170" className={`arch-path ${architectureTourStep === 0 ? "tour-path" : ""}`} />
            <path d="M 150 183 L 180 183" className={`arch-path ${architectureTourStep === 0 ? "tour-path" : ""}`} />
            <path d="M 150 293 L 180 198" className={`arch-path ${architectureTourStep === 0 ? "tour-path" : ""}`} />
            <path d="M 300 184 L 330 184" className={`arch-path ${architectureTourStep === 1 ? "tour-path" : ""}`} />
            <path d="M 460 184 L 490 184" className={`arch-path ${architectureTourStep === 2 ? "tour-path" : ""}`} />
            <path d="M 630 184 L 660 184" className={`arch-path ${architectureTourStep === 3 ? "tour-path" : ""}`} />
            <path d="M 800 184 L 830 184" className={`arch-path ${architectureTourStep === 5 || architectureTourStep === 6 ? "tour-path" : ""}`} />
            <path d="M 560 248 L 560 295" className={`arch-path purple ${architectureTourStep === 4 ? "tour-path" : ""}`} />
          </svg>
        </div>
      </section>

      {/* FLOATING SHEN AI CHATBOT */}
      <div className="floating-chat-container">
        {!chatOpen && (
          <button className="chat-toggle-btn" onClick={() => setChatOpen(true)}>
            <span>SHEN AI Assistant</span>
          </button>
        )}

        {chatOpen && (
          <div className="chat-window">
            <div className="chat-header">
              <div className="chat-header-title">
                <span className="ai-dot" />
                <h4>SHEN Security Assistant</h4>
              </div>
              <button className="chat-close-btn" onClick={() => setChatOpen(false)} aria-label="Close assistant">✕</button>
            </div>

            <div className="chat-messages-body">
              {chatMessages.map((m, idx) => (
                <div key={idx} className={`chat-message ${m.sender}`}>
                  <div className="message-text">{m.text}</div>
                  <span className="message-time">{m.time}</span>
                </div>
              ))}
              {chatLoading && (
                <div className="chat-message shen loading">
                  <span className="typing-dots">Querying SHEN backend telemetry...</span>
                </div>
              )}
            </div>

            <div className="quick-chips-row">
              {[
                ["Which cloud has the highest suspicious activity?", "Top threat cloud?"],
                ["Why was this request marked suspicious?", "Explain detection"],
                ["Explain the latest cross-cloud incident.", "Latest incident"],
                ["What is the latest federated learning round?", "FL round status"],
                ["Summarize the current simulation.", "Summary"],
              ].map(([prompt, label]) => (
                <button key={label} className="chip-btn" onClick={() => submitChatQuery(prompt)} disabled={chatLoading}>
                  {label}
                </button>
              ))}
            </div>

            <form className="chat-input-form" onSubmit={handleSendChat}>
              <input
                type="text"
                placeholder="Ask about threats, incidents, or FL rounds..."
                value={chatInput}
                onChange={(e) => setChatInput(e.target.value)}
                className="chat-text-input"
              />
              <button type="submit" className="chat-send-btn" disabled={chatLoading}>
                Send
              </button>
            </form>
          </div>
        )}
      </div>

      {/* YAML POLICY MODAL */}
      {selectedPolicyYaml && (
        <div className="modal-overlay" onClick={() => setSelectedPolicyYaml(null)}>
          <div className="modal-content" onClick={(e) => e.stopPropagation()}>
            <div className="modal-header">
              <h3>Calico NetworkPolicy Manifest</h3>
              <button className="modal-close" onClick={() => setSelectedPolicyYaml(null)} aria-label="Close modal">✕</button>
            </div>
            <pre className="yaml-code-block">{selectedPolicyYaml}</pre>
          </div>
        </div>
      )}

      {/* LIVE ALERT INVESTIGATION MODAL */}
      {inspectedAlert && (() => {
        const d = inspectedAlert.details || {};
        const se = d.structured_explanation || d.explanation?.structured;
        const intel = d.threat_intel;
        const mUrl = intel?.is_mapped ? safeMitreUrl(intel.technique_id, intel.technique_url) : null;
        const rb = d.risk_breakdown;
        const beh = d.behavioral_analysis;
        const rm = d.rule_matches;
        const seq = d.sequence_correlation;
        const inc = d.incident_info;
        const nProb = typeof d.normal_probability === "number" ? d.normal_probability : Math.max(0, 100 - inspectedAlert.ml_confidence);
        const sProb = typeof d.suspicious_probability === "number" ? d.suspicious_probability : inspectedAlert.ml_confidence;
        const relatedIds: number[] = (se?.supporting_evidence?.related_event_ids as number[]) || inc?.event_ids || seq?.related_event_ids || [];

        return (
          <div className="modal-overlay" onClick={() => setInspectedAlert(null)}>
            <div className="modal-content investigation-modal" onClick={(e) => e.stopPropagation()}>
              <div className="modal-header">
                <h3>
                  Investigation — {d.detection_id || `Alert #${inspectedAlert.alert_id}`}
                </h3>
                <button className="modal-close" onClick={() => setInspectedAlert(null)} aria-label="Close investigation">✕</button>
              </div>
              <div className="inv-modal-body">
                <div className="inv-modal-grid">
                  <div className="inv-modal-card">
                    <span className="se-label">1. Event Overview</span>
                    <p className="se-text">
                      <strong>{d.rule || inspectedAlert.event_type}</strong> on{" "}
                      <span className={`tenant-mini-badge ${inspectedAlert.tenant_id.toLowerCase()}`}>{inspectedAlert.tenant_id}</span>
                      {" "}· Event #{d.event_id ?? inspectedAlert.alert_id} · {inspectedAlert.created_at}
                    </p>
                    {se?.what_happened && <p className="se-text" style={{ marginTop: "0.35rem" }}>{se.what_happened}</p>}
                  </div>
                  <div className="inv-modal-card">
                    <span className="se-label">2–4. Classification, Probabilities, Risk & Severity</span>
                    <p className="se-text">
                      Classification: <strong>{d.classification || classifyProbabilities(nProb, sProb).label}</strong> ·{" "}
                      Normal Prob: <strong>{nProb.toFixed(1)}%</strong> · Suspicious Prob: <strong>{sProb.toFixed(1)}%</strong>
                    </p>
                    <p className="se-text" style={{ marginTop: "0.25rem" }}>
                      Composite Risk: <strong>{inspectedAlert.risk_score}/100</strong> ({rb?.formula || "R = 0.5*M + 0.3*S + 0.2*C"}) ·{" "}
                      Severity: <span className={`severity-tag ${inspectedAlert.severity}`}>{inspectedAlert.severity.toUpperCase()}</span>
                    </p>
                    {rb?.context_breakdown?.dominant_source && (
                      <p className="se-note">Context risk driver: {rb.context_breakdown.dominant_source} ({rb.context_risk_input}/100, non-double-counted).</p>
                    )}
                  </div>
                </div>

                <div className="inv-modal-card">
                  <span className="se-label">5. Detection Sources</span>
                  {d.detection_sources && d.detection_sources.length > 0 ? (
                    <ul className="se-steps">
                      {d.detection_sources.map((src, i) => (
                        <li key={i}><strong>{src.source}</strong> ({src.status}): {src.detail}</li>
                      ))}
                    </ul>
                  ) : (
                    <p className="se-text">No independent detection sources recorded.</p>
                  )}
                </div>

                <div className="inv-modal-grid">
                  <div className="inv-modal-card">
                    <span className="se-label">6. Behavioral Deviations</span>
                    <p className="se-text">
                      Status: <strong>{beh?.baseline_status || "unavailable"}</strong>
                      {beh?.baseline_samples != null ? ` (${beh.baseline_samples} baseline samples)` : ""}
                      {beh?.anomaly_score != null ? ` · Score: ${beh.anomaly_score}/100` : ""}
                    </p>
                    <p className="se-text" style={{ marginTop: "0.25rem" }}>{beh?.summary || "No behavioral baseline data available."}</p>
                  </div>
                  <div className="inv-modal-card">
                    <span className="se-label">7. Rule Matches & Model Attribution</span>
                    {rm?.matched && rm.matches ? (
                      <ul className="se-steps">
                        {rm.matches.map((m) => (
                          <li key={m.rule_id}><strong>{m.rule_id}</strong> ({m.rule_name}): {m.explanation}</li>
                        ))}
                      </ul>
                    ) : (
                      <p className="se-text">No deterministic rule matches triggered.</p>
                    )}
                    <p className="se-note" style={{ marginTop: "0.35rem" }}>
                      {se?.model_explanation?.note || "Feature attribution reflects deviation from the benign reference vector, not causal proof."}
                    </p>
                  </div>
                </div>

                <div className="inv-modal-grid">
                  <div className="inv-modal-card">
                    <span className="se-label">8–10. Related Events & Cross-Cloud Relationships</span>
                    {inc ? (
                      <p className="se-text">
                        Confirmed Cross-Cloud Incident <strong>#{inc.incident_id}</strong> across {(inc.tenant_ids || []).join(", ")} (signature: <code>{inc.signature}</code>).
                      </p>
                    ) : seq ? (
                      <p className="se-text">{seq.summary}</p>
                    ) : (
                      <p className="se-text">No additional correlation evidence is currently available.</p>
                    )}
                    {relatedIds.length > 0 && (
                      <p className="se-note">Related event ID(s): {relatedIds.map((id) => `#${id}`).join(", ")}</p>
                    )}
                  </div>
                  <div className="inv-modal-card">
                    <span className="se-label">11. MITRE ATT&CK Mapping</span>
                    {mUrl && intel ? (
                      <>
                        <a href={mUrl} target="_blank" rel="noopener noreferrer" className="tech-id-link">
                          {intel.technique_id} — {intel.technique_name} ({intel.tactic}) ↗
                        </a>
                        <p className="se-text" style={{ marginTop: "0.25rem" }}>{intel.rationale}</p>
                        {intel.data_components && intel.data_components.length > 0 && (
                          <p className="se-note">Data Components: {intel.data_components.join(", ")}</p>
                        )}
                      </>
                    ) : (
                      <p className="se-text">
                        ATT&CK technique not confidently mapped.{" "}
                        <a href={MITRE_TECHNIQUES_BROWSE} target="_blank" rel="noopener noreferrer" className="mitre-browse-link">
                          Browse MITRE ATT&CK Techniques ↗
                        </a>
                      </p>
                    )}
                  </div>
                </div>

                <div className="inv-modal-card">
                  <span className="se-label">12. Recommended Investigation Steps</span>
                  {se?.recommended_next_steps && se.recommended_next_steps.length > 0 ? (
                    <ul className="se-steps">
                      {se.recommended_next_steps.map((step, i) => (
                        <li key={i}>{step}</li>
                      ))}
                    </ul>
                  ) : (
                    <p className="se-text">Review event telemetry and monitor tenant activity.</p>
                  )}
                </div>
              </div>
            </div>
          </div>
        );
      })()}
    </div>
  );
}
