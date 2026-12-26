import React, { useState, useEffect } from "react";

interface ThreatIntelOverview {
  total_events_analyzed: number;
  unique_incidents: number;
  cross_cloud_incidents: number;
  mapped_events: number;
  unmapped_events: number;
  benign_baseline_events?: number;
  suspicious_unmapped_events?: number;
  critical_high_incidents: number;
  active_investigations: number;
  recent_records: any[];
  tactic_distribution: Record<string, number>;
}

interface TechniqueMapping {
  mapping_id: number;
  event_id: number;
  technique_id: string;
  technique_name: string;
  tactic: string;
  confidence: number;
  rationale: string;
  evidence: string;
  tenant_id: string;
  created_at: string;
  rule?: string;
  timestamp?: string;
  is_suspicious?: number;
  event_type?: string;
  ground_truth?: number;
  model_confidence?: number;
  technique_url?: string | null;
  mapping_status?: string;
}

const MITRE_ID_PATTERN = /^T\d{4}(?:\.\d{3})?$/;
const MITRE_CATALOGUE_BROWSE_URL = "https://attack.mitre.org/techniques/";

export function isValidMitreTechniqueId(id?: string | null): boolean {
  if (!id || typeof id !== "string") return false;
  return MITRE_ID_PATTERN.test(id.trim());
}

export function resolveMitreTechniqueUrl(
  techniqueId?: string | null,
  catalogueLookup?: Map<string, string>,
  explicitUrl?: string | null,
): string | null {
  if (!isValidMitreTechniqueId(techniqueId)) return null;
  const cleaned = techniqueId!.trim();
  if (explicitUrl && explicitUrl.startsWith("https://attack.mitre.org/techniques/")) {
    return explicitUrl;
  }
  const catalogUrl = catalogueLookup?.get(cleaned);
  if (catalogUrl && catalogUrl.startsWith("https://attack.mitre.org/techniques/")) {
    return catalogUrl;
  }
  return `${MITRE_CATALOGUE_BROWSE_URL}${cleaned.replace(".", "/")}/`;
}

interface CatalogueTechnique {
  technique_id: string;
  technique_name: string;
  tactic: string;
  tactic_id: string;
  description: string;
  url: string;
  platforms?: string[];
  default_severity: string;
}

interface Props {
  apiBase: string;
  onSelectEvent?: (eventId: number) => void;
  liveTrigger?: number;
}

function safeParseEvidence(raw: string | undefined | null): string {
  if (!raw) return "No raw payload evidence";
  if (typeof raw !== "string") return JSON.stringify(raw, null, 2);
  try {
    return JSON.stringify(JSON.parse(raw), null, 2);
  } catch {
    return raw;
  }
}

export default function ThreatIntelligenceView({ apiBase, onSelectEvent, liveTrigger }: Props) {
  const [overview, setOverview] = useState<ThreatIntelOverview | null>(null);
  const [mappings, setMappings] = useState<TechniqueMapping[]>([]);
  const [catalogue, setCatalogue] = useState<CatalogueTechnique[]>([]);
  const [incidents, setIncidents] = useState<any[]>([]);
  const [loading, setLoading] = useState<boolean>(true);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [selectedTactic, setSelectedTactic] = useState<string>("all");
  const [tenantFilter, setTenantFilter] = useState<string>("all");
  const [searchQuery, setSearchQuery] = useState<string>("");
  const [activeTab, setActiveTab] = useState<"mappings" | "catalogue" | "investigation">("mappings");
  const [selectedIncidentId, setSelectedIncidentId] = useState<number | null>(null);
  const [incidentDetail, setIncidentDetail] = useState<any | null>(null);
  const [loadingIncident, setLoadingIncident] = useState<boolean>(false);
  const [selectedMapping, setSelectedMapping] = useState<TechniqueMapping | null>(null);

  const fetchOverviewAndMappings = async () => {
    try {
      const [ovRes, mapRes, catRes, incRes] = await Promise.all([
        fetch(`${apiBase}/api/threat-intel/overview`),
        fetch(`${apiBase}/api/threat-intel/mappings?limit=100`),
        fetch(`${apiBase}/api/threat-intel/catalogue`),
        fetch(`${apiBase}/api/intelligence/incidents?limit=20`),
      ]);
      if (ovRes.ok) setOverview(await ovRes.json());
      if (mapRes.ok) setMappings(await mapRes.json());
      if (catRes.ok) {
        const catData = await catRes.json();
        setCatalogue(catData.techniques || []);
      }
      if (incRes.ok) {
        const incData = await incRes.json();
        if (Array.isArray(incData)) setIncidents(incData);
      }
      setErrorMsg(null);
    } catch (err) {
      console.error("Failed to load Threat Intelligence data", err);
      setErrorMsg("Unable to reach Threat Intelligence API. Verify the backend is running.");
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    fetchOverviewAndMappings();
  }, [liveTrigger]);

  const loadIncidentDetail = async (incId: number) => {
    setSelectedIncidentId(incId);
    setLoadingIncident(true);
    try {
      const res = await fetch(`${apiBase}/api/threat-intel/incidents/${incId}/detail`);
      if (res.ok) {
        setIncidentDetail(await res.json());
        setActiveTab("investigation");
      }
    } catch (err) {
      console.error("Failed to load incident investigation details", err);
    } finally {
      setLoadingIncident(false);
    }
  };

  // Tactics list
  const TACTICS = [
    "all",
    "Initial Access",
    "Execution",
    "Persistence",
    "Privilege Escalation",
    "Defense Evasion",
    "Credential Access",
    "Discovery",
    "Lateral Movement",
    "Command and Control",
    "Impact",
  ];

  const catalogueUrlMap = React.useMemo(() => {
    const map = new Map<string, string>();
    for (const tech of catalogue) {
      if (tech.technique_id && tech.url) {
        map.set(tech.technique_id.trim(), tech.url);
      }
    }
    return map;
  }, [catalogue]);

  const filteredMappings = mappings.filter((m) => {
    if (selectedTactic !== "all" && (m.tactic || "").toLowerCase() !== selectedTactic.toLowerCase()) return false;
    if (tenantFilter !== "all" && m.tenant_id !== tenantFilter) return false;
    if (searchQuery) {
      const q = searchQuery.toLowerCase();
      const matchTech =
        (m.technique_id || "").toLowerCase().includes(q) ||
        (m.technique_name || "").toLowerCase().includes(q);
      const matchEv =
        (typeof m.evidence === "string" ? m.evidence : "").toLowerCase().includes(q) ||
        (m.rationale || "").toLowerCase().includes(q);
      const matchRule = (m.rule || "").toLowerCase().includes(q);
      const matchTenant = (m.tenant_id || "").toLowerCase().includes(q);
      if (!matchTech && !matchEv && !matchRule && !matchTenant) return false;
    }
    return true;
  });

  const filteredCatalogue = catalogue.filter((t) => {
    if (selectedTactic !== "all" && t.tactic.toLowerCase() !== selectedTactic.toLowerCase()) return false;
    if (searchQuery) {
      const q = searchQuery.toLowerCase();
      return (
        t.technique_id.toLowerCase().includes(q) ||
        t.technique_name.toLowerCase().includes(q) ||
        t.description.toLowerCase().includes(q)
      );
    }
    return true;
  });

  return (
    <section className="section-container" id="threat-intel">
      <div className="section-title-row">
        <div>
          <h2>Threat Intelligence Engine</h2>
          <span className="section-badge intel-badge">MITRE ATT&CK Enterprise Matrix v14.1</span>
        </div>
        <div className="intel-tab-pills">
          <button
            className={`pill-btn ${activeTab === "mappings" ? "active" : ""}`}
            onClick={() => setActiveTab("mappings")}
          >
            Observed Mappings ({filteredMappings.length})
          </button>
          <button
            className={`pill-btn ${activeTab === "catalogue" ? "active" : ""}`}
            onClick={() => setActiveTab("catalogue")}
          >
            MITRE Catalogue ({catalogue.length})
          </button>
          <button
            className={`pill-btn ${activeTab === "investigation" ? "active" : ""}`}
            onClick={() => {
              setActiveTab("investigation");
              if (!selectedIncidentId && incidents.length > 0) {
                loadIncidentDetail(incidents[0].incident_id);
              }
            }}
          >
            Incidents ({incidents.length})
          </button>
        </div>
      </div>

      {errorMsg && <div className="inline-error-banner" role="alert">{errorMsg}</div>}

      <p className="section-desc">
        Contextual threat intelligence correlating real-time Falco runtime events to curated MITRE ATT&CK Enterprise techniques across AWS, Azure, and GCP. Every mapping includes genuine evidence, confidence scoring, and explicit handling for unmapped benign behavior.
      </p>

      {/* 4.1 THREAT INTELLIGENCE OVERVIEW KPIS */}
      <div className="kpi-section intel-kpis">
        <div className="kpi-card">
          <span className="kpi-label">TOTAL ANALYZED</span>
          <div className="kpi-value blue">{overview?.total_events_analyzed ?? "—"}</div>
          <span className="kpi-sub">Runtime Telemetry Events</span>
        </div>
        <div className="kpi-card">
          <span className="kpi-label">ATT&CK MAPPED</span>
          <div className="kpi-value gold">{overview?.mapped_events ?? "—"}</div>
          <span className="kpi-sub">Verified MITRE Techniques</span>
        </div>
        <div className="kpi-card">
          <span className="kpi-label">UNMAPPED (BENIGN)</span>
          <div className="kpi-value green">{overview?.benign_baseline_events ?? overview?.unmapped_events ?? "—"}</div>
          <span className="kpi-sub">
            {overview?.suspicious_unmapped_events
              ? `${overview.suspicious_unmapped_events} suspicious unmapped`
              : "Explicit Non-Attributed State"}
          </span>
        </div>
        <div className="kpi-card">
          <span className="kpi-label">UNIQUE INCIDENTS</span>
          <div className="kpi-value purple">{overview?.unique_incidents ?? "—"}</div>
          <span className="kpi-sub">{overview?.cross_cloud_incidents ?? 0} Cross-Cloud Campaigns</span>
        </div>
        <div className="kpi-card">
          <span className="kpi-label">CRITICAL / HIGH</span>
          <div className="kpi-value red">{overview?.critical_high_incidents ?? "—"}</div>
          <span className="kpi-sub">{overview?.active_investigations ?? 0} Active Investigations</span>
        </div>
      </div>

      {/* FILTERS & SEARCH BAR */}
      <div className="intel-filter-bar">
        <div className="intel-search-group">
          <span className="search-icon">🔍</span>
          <input
            type="text"
            className="intel-search-input"
            placeholder="Search by Technique ID, rule, evidence, or tenant (e.g. T1496, xmrig, T001)..."
            value={searchQuery}
            onChange={(e) => setSearchQuery(e.target.value)}
          />
          {searchQuery && (
            <button className="clear-btn" onClick={() => setSearchQuery("")}>
              ✕
            </button>
          )}
        </div>

        <div className="intel-select-group">
          <label>Tenant:</label>
          <select
            value={tenantFilter}
            onChange={(e) => setTenantFilter(e.target.value)}
            className="intel-select"
          >
            <option value="all">All Cloud Tenants</option>
            <option value="T001">AWS Cloud (T001)</option>
            <option value="T002">Azure Cloud (T002)</option>
            <option value="T003">GCP Cloud (T003)</option>
          </select>
        </div>
      </div>

      {/* TACTIC PILLS BAR */}
      <div className="tactic-pills-scroll">
        {TACTICS.map((tactic) => {
          const count = tactic === "all" ? mappings.length : overview?.tactic_distribution?.[tactic] || 0;
          return (
            <button
              key={tactic}
              className={`tactic-pill ${selectedTactic.toLowerCase() === tactic.toLowerCase() ? "active" : ""}`}
              onClick={() => setSelectedTactic(tactic)}
            >
              {tactic.toUpperCase()}
              {count > 0 && <span className="pill-badge">{count}</span>}
            </button>
          );
        })}
      </div>

      {/* TAB 1: OBSERVED EVENT-TECHNIQUE MAPPINGS */}
      {activeTab === "mappings" && (
        <div className="intel-table-container">
          <div className="table-header-info">
            <span className="info-title">Observed Event-to-Technique Mappings</span>
            <span className="info-subtitle">Showing {filteredMappings.length} runtime mappings</span>
          </div>

          {loading ? (
            <div className="intel-loading">Loading threat intelligence mappings...</div>
          ) : filteredMappings.length === 0 ? (
            <div className="intel-empty">
              <span>No technique mappings matching the selected filter criteria.</span>
              <span className="empty-sub">Simulate runtime threats or adjust filter criteria above.</span>
            </div>
          ) : (
            <div className="table-responsive">
              <table className="intel-table">
                <thead>
                  <tr>
                    <th>Event ID</th>
                    <th>Tenant</th>
                    <th>Observed Rule</th>
                    <th>Tactic</th>
                    <th>Technique ID & Name</th>
                    <th>Confidence</th>
                    <th>Evidence & Rationale</th>
                    <th>Actions</th>
                  </tr>
                </thead>
                <tbody>
                  {filteredMappings.map((m) => {
                    const techniqueUrl = resolveMitreTechniqueUrl(
                      m.technique_id,
                      catalogueUrlMap,
                      m.technique_url,
                    );
                    const isMappedValid = techniqueUrl !== null;
                    const isSuspiciousUnmapped =
                      !isMappedValid &&
                      (m.mapping_status === "unmapped_suspicious" ||
                        m.is_suspicious === 1 ||
                        m.ground_truth === 1);
                    const tenantClass =
                      m.tenant_id === "T001" ? "aws" : m.tenant_id === "T002" ? "azure" : "gcp";
                    const confPct = Math.round((m.confidence || 0) * 100);

                    return (
                      <tr key={m.mapping_id} className={!isMappedValid ? "unmapped-row" : "mapped-row"}>
                        <td>
                          <span className="event-id-badge">#{m.event_id}</span>
                        </td>
                        <td>
                          <span className={`tenant-tag ${tenantClass}`}>{m.tenant_id}</span>
                        </td>
                        <td>
                          <div className="rule-cell">
                            <span className="rule-name">{m.rule || "Runtime Event"}</span>
                            {m.timestamp && <span className="timestamp-cell">{m.timestamp.slice(11, 19)}</span>}
                          </div>
                        </td>
                        <td>
                          <span className={`tactic-badge ${(m.tactic || "normal").toLowerCase().replace(/\s+/g, "-")}`}>
                            {m.tactic}
                          </span>
                        </td>
                        <td>
                          {isMappedValid ? (
                            <div className="tech-cell">
                              <a
                                href={techniqueUrl}
                                target="_blank"
                                rel="noopener noreferrer"
                                className="tech-id-link"
                                title={`Open official MITRE ATT&CK page for ${m.technique_id}`}
                              >
                                {m.technique_id} ↗
                              </a>
                              <span className="tech-name">{m.technique_name}</span>
                            </div>
                          ) : isSuspiciousUnmapped ? (
                            <div className="tech-cell">
                              <span className="unmapped-suspicious-label">
                                UNMAPPED — SUSPICIOUS ACTIVITY
                              </span>
                              <a
                                href={MITRE_CATALOGUE_BROWSE_URL}
                                target="_blank"
                                rel="noopener noreferrer"
                                className="mitre-browse-link"
                              >
                                Browse MITRE ATT&CK Techniques ↗
                              </a>
                            </div>
                          ) : (
                            <span
                              className="unmapped-label"
                              title="Normal workload activity. No adversary technique is applicable."
                            >
                              BENIGN BASELINE
                            </span>
                          )}
                        </td>
                        <td>
                          <div className="conf-bar-group">
                            <div className="conf-bar-track">
                              <div
                                className={`conf-bar-fill ${confPct >= 80 ? "high" : confPct >= 50 ? "med" : "low"}`}
                                style={{ width: `${confPct}%` }}
                              />
                            </div>
                            <span className="conf-val">{confPct}%</span>
                          </div>
                        </td>
                        <td>
                          <div className="rationale-cell">
                            <p className="rationale-text">{m.rationale}</p>
                            {m.evidence && m.evidence !== "{}" && (
                              <code className="evidence-code">
                                {m.evidence.length > 60 ? `${m.evidence.slice(0, 60)}...` : m.evidence}
                              </code>
                            )}
                          </div>
                        </td>
                        <td>
                          <div className="action-btns">
                            <button
                              className="inspect-btn"
                              title="Inspect Full Mapping Evidence"
                              onClick={() => setSelectedMapping(m)}
                            >
                              Inspect
                            </button>
                            {onSelectEvent && (
                              <button
                                className="raw-btn"
                                title="View Raw Event in AI Analysis"
                                onClick={() => onSelectEvent(m.event_id)}
                              >
                                Raw
                              </button>
                            )}
                          </div>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
        </div>
      )}

      {/* TAB 2: MITRE ATT&CK CATALOGUE KNOWLEDGE BASE */}
      {activeTab === "catalogue" && (
        <div className="catalogue-grid-container">
          <div className="table-header-info">
            <span className="info-title">Curated Enterprise MITRE ATT&CK Knowledge Catalogue</span>
            <span className="info-subtitle">
              Version: MITRE ATT&CK Enterprise v14.1 • {filteredCatalogue.length} curated multi-cloud techniques
            </span>
          </div>

          <div className="catalogue-cards-grid">
            {filteredCatalogue.map((tech) => (
              <div key={tech.technique_id} className="cat-card">
                <div className="cat-card-header">
                  <div className="cat-id-group">
                    <span className="cat-tech-id">{tech.technique_id}</span>
                    <span className={`tactic-badge ${tech.tactic.toLowerCase().replace(/\s+/g, "-")}`}>
                      {tech.tactic}
                    </span>
                  </div>
                  <a
                    href={tech.url}
                    target="_blank"
                    rel="noreferrer"
                    className="cat-link"
                    title="Open official MITRE ATT&CK definition"
                  >
                    attack.mitre.org ↗
                  </a>
                </div>
                <h4 className="cat-tech-title">{tech.technique_name}</h4>
                <p className="cat-desc">{tech.description}</p>
                <div className="cat-footer">
                  <span className="cat-platform">
                    Platforms: {tech.platforms?.join(", ") || "Containers, Cloud, Linux"}
                  </span>
                  <span className={`cat-severity ${tech.default_severity}`}>
                    Severity: {tech.default_severity.toUpperCase()}
                  </span>
                </div>
              </div>
            ))}
          </div>
        </div>
      )}

      {/* TAB 3: INCIDENT DETAIL INVESTIGATION */}
      {activeTab === "investigation" && (
        <div className="incident-investigation-pane">
          {incidents.length === 0 ? (
            <div className="intel-empty">
              <span>No cross-cloud incidents recorded yet.</span>
              <span className="empty-sub">Run an Attack Simulation to generate correlated multi-cloud campaigns.</span>
            </div>
          ) : (
            <>
              <div className="inv-selector-bar">
                <label htmlFor="intel-incident-select">Investigate Incident:</label>
                <select
                  id="intel-incident-select"
                  className="intel-select"
                  value={selectedIncidentId ?? incidents[0]?.incident_id ?? ""}
                  onChange={(e) => loadIncidentDetail(Number(e.target.value))}
                >
                  {incidents.map((inc) => (
                    <option key={inc.incident_id} value={inc.incident_id}>
                      #{inc.incident_id} — {inc.signature} ({(inc.tenant_ids || []).join(", ")})
                    </option>
                  ))}
                </select>
              </div>
              {loadingIncident ? (
                <div className="intel-loading">Loading incident investigation telemetry...</div>
              ) : incidentDetail ? (
                <>
                  <div className="inv-header">
                    <div>
                      <h3>Investigation: Incident #{incidentDetail.incident?.incident_id}</h3>
                      <p className="inv-subtitle">{incidentDetail.incident?.title}</p>
                    </div>
                    <div className="inv-badges">
                      <span className={`severity-tag ${incidentDetail.incident?.severity || "high"}`}>
                        {(incidentDetail.incident?.severity || "HIGH").toUpperCase()}
                      </span>
                      <span className="risk-score-badge">
                        Risk: {incidentDetail.incident?.risk_score ?? 0}/100
                      </span>
                      {(incidentDetail.is_cross_cloud ?? ((incidentDetail.incident?.tenant_ids || []).length >= 2)) && (
                        <span className="cross-cloud-pill">MULTI-CLOUD COORDINATED</span>
                      )}
                    </div>
                  </div>

                  <div className="inv-meta-grid">
                    <div className="inv-meta-card">
                      <span className="meta-label">Correlation Signature</span>
                      <code className="meta-val">{incidentDetail.incident?.signature || "—"}</code>
                    </div>
                    <div className="inv-meta-card">
                      <span className="meta-label">Impacted Clouds</span>
                      <div className="tenants-row">
                        {(incidentDetail.tenant_ids || incidentDetail.incident?.tenant_ids || []).map((t: string) => (
                          <span key={t} className={`tenant-tag ${t === "T001" ? "aws" : t === "T002" ? "azure" : "gcp"}`}>
                            {t}
                          </span>
                        ))}
                      </div>
                    </div>
                    <div className="inv-meta-card">
                      <span className="meta-label">Investigation Status</span>
                      <span className="meta-status">{(incidentDetail.incident?.status || "investigating").toUpperCase()}</span>
                    </div>
                    <div className="inv-meta-card">
                      <span className="meta-label">Correlated Events</span>
                      <span className="meta-val">
                        {incidentDetail.total_correlated_events ?? (incidentDetail.events?.length || 0)} telemetry events
                      </span>
                    </div>
                  </div>

                  <div className="inv-events-section">
                    <h4>Correlated Telemetry Sequence</h4>
                    <div className="inv-events-list">
                      {(incidentDetail.events || []).map((ev: any, idx: number) => {
                        const mappingList = incidentDetail.att_ck_mappings || incidentDetail.technique_mappings || [];
                        const mapping = mappingList.find((m: any) => m.event_id === ev.event_id);
                        return (
                          <div key={ev.event_id} className="inv-event-card">
                            <div className="inv-ev-top">
                              <span className="step-num">Step {idx + 1}</span>
                              <span className={`tenant-tag ${ev.tenant_id === "T001" ? "aws" : ev.tenant_id === "T002" ? "azure" : "gcp"}`}>
                                {ev.tenant_id}
                              </span>
                              <span className="ev-rule">{ev.rule}</span>
                              <span className="ev-time">{ev.timestamp}</span>
                            </div>
                            {mapping && (() => {
                              const invUrl = resolveMitreTechniqueUrl(
                                mapping.technique_id,
                                catalogueUrlMap,
                                mapping.technique_url,
                              );
                              const invSuspUnmapped =
                                !invUrl &&
                                (mapping.mapping_status === "unmapped_suspicious" ||
                                  ev.is_suspicious === 1 ||
                                  ev.ground_truth === 1);
                              return (
                                <div className="inv-mapping-box">
                                  <span className="mapping-title">MITRE ATT&CK:</span>
                                  {invUrl ? (
                                    <a
                                      href={invUrl}
                                      target="_blank"
                                      rel="noopener noreferrer"
                                      className="mapping-tech tech-id-link"
                                    >
                                      {mapping.technique_id} — {mapping.technique_name} ({mapping.tactic}) ↗
                                    </a>
                                  ) : invSuspUnmapped ? (
                                    <span className="mapping-tech unmapped-suspicious-label">
                                      UNMAPPED — SUSPICIOUS ACTIVITY{" "}
                                      <a
                                        href={MITRE_CATALOGUE_BROWSE_URL}
                                        target="_blank"
                                        rel="noopener noreferrer"
                                        className="mitre-browse-link"
                                      >
                                        Browse MITRE ATT&CK Techniques ↗
                                      </a>
                                    </span>
                                  ) : (
                                    <span
                                      className="mapping-tech unmapped-label"
                                      title="Normal workload activity. No adversary technique is applicable."
                                    >
                                      BENIGN BASELINE
                                    </span>
                                  )}
                                  <p className="mapping-rat">{mapping.rationale}</p>
                                </div>
                              );
                            })()}
                            <div className="inv-ev-actions">
                              {onSelectEvent && (
                                <button
                                  className="inspect-btn-sm"
                                  onClick={() => onSelectEvent(ev.event_id)}
                                >
                                  View Original Event #{ev.event_id} ↗
                                </button>
                              )}
                            </div>
                          </div>
                        );
                      })}
                    </div>
                  </div>
                </>
              ) : (
                <div className="intel-empty">Select an incident above to inspect its correlated events.</div>
              )}
            </>
          )}
        </div>
      )}

      {/* MAPPING DETAIL MODAL */}
      {selectedMapping && (
        <div className="intel-modal-overlay" onClick={() => setSelectedMapping(null)}>
          <div className="intel-modal-content" onClick={(e) => e.stopPropagation()}>
            <div className="modal-header">
              <h3>MITRE ATT&CK Mapping Evidence — Event #{selectedMapping.event_id}</h3>
              <button className="close-btn" onClick={() => setSelectedMapping(null)}>
                ✕
              </button>
            </div>
            <div className="modal-body">
              <div className="modal-row">
                <span className="modal-key">Cloud Tenant:</span>
                <span className="modal-val">{selectedMapping.tenant_id}</span>
              </div>
              <div className="modal-row">
                <span className="modal-key">Observed Rule:</span>
                <span className="modal-val">{selectedMapping.rule || "Runtime Event"}</span>
              </div>
              <div className="modal-row">
                <span className="modal-key">Tactic:</span>
                <span className="modal-val">{selectedMapping.tactic}</span>
              </div>
              <div className="modal-row">
                <span className="modal-key">Technique ID:</span>
                <span className="modal-val">
                  {(() => {
                    const modalUrl = resolveMitreTechniqueUrl(
                      selectedMapping.technique_id,
                      catalogueUrlMap,
                      selectedMapping.technique_url,
                    );
                    if (modalUrl) {
                      return (
                        <a
                          href={modalUrl}
                          target="_blank"
                          rel="noopener noreferrer"
                          className="tech-id-link"
                        >
                          {selectedMapping.technique_id} — {selectedMapping.technique_name} ↗
                        </a>
                      );
                    }
                    const isModalSuspUnmapped =
                      selectedMapping.mapping_status === "unmapped_suspicious" ||
                      selectedMapping.is_suspicious === 1 ||
                      selectedMapping.ground_truth === 1;
                    if (isModalSuspUnmapped) {
                      return (
                        <span>
                          <span className="unmapped-suspicious-label">UNMAPPED — SUSPICIOUS ACTIVITY</span>
                          {" · "}
                          <a
                            href={MITRE_CATALOGUE_BROWSE_URL}
                            target="_blank"
                            rel="noopener noreferrer"
                            className="mitre-browse-link"
                          >
                            Browse MITRE ATT&CK Techniques ↗
                          </a>
                        </span>
                      );
                    }
                    return (
                      <span
                        className="unmapped-label"
                        title="Normal workload activity. No adversary technique is applicable."
                      >
                        BENIGN BASELINE
                      </span>
                    );
                  })()}
                </span>
              </div>
              <div className="modal-row">
                <span className="modal-key">Mapping Confidence:</span>
                <span className="modal-val">
                  {Math.round((selectedMapping.confidence || 0) * 100)}% (Evidence heuristic)
                </span>
              </div>
              <div className="modal-row">
                <span className="modal-key">Mapping Rationale:</span>
                <p className="modal-val text-block">{selectedMapping.rationale}</p>
              </div>
              <div className="modal-row">
                <span className="modal-key">Supporting Evidence:</span>
                <pre className="evidence-pre">
                  {safeParseEvidence(selectedMapping.evidence)}
                </pre>
              </div>
            </div>
            <div className="modal-footer">
              {onSelectEvent && (
                <button
                  className="pill-btn active"
                  onClick={() => {
                    onSelectEvent(selectedMapping.event_id);
                    setSelectedMapping(null);
                  }}
                >
                  Inspect Raw Event in AI Analysis ↗
                </button>
              )}
              <button className="pill-btn" onClick={() => setSelectedMapping(null)}>
                Close
              </button>
            </div>
          </div>
        </div>
      )}
    </section>
  );
}
