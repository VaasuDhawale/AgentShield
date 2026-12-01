import { z } from 'zod';

// Keep schema validation compatible with the console's script policy.
z.config({ jitless: true });

export const id = z.guid();
const label = z.string();
const moment = z.string().refine(value => Number.isFinite(Date.parse(value)));
const score = z.number().min(0).max(100);
const count = z.number().int().nonnegative();
export const severity = z.enum(['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO']);
export const decision = z.enum(['ALLOW', 'DENY', 'REQUIRE_APPROVAL']);
export const classification = z.enum(['PUBLIC', 'INTERNAL', 'CONFIDENTIAL', 'RESTRICTED', 'SECRET']);
export const dlpAction = z.enum(['ALLOW', 'REDACT', 'TOKENIZE', 'REQUIRE_APPROVAL', 'BLOCK']);

export const tenant = z.object({ id, name: label });
export const profile = z.object({ id, email: z.string().email(), full_name: label, is_superuser: z.boolean(),
  active_role: label.nullable(), active_tenant_id: id, active_tenant_name: label,
  available_tenants: tenant.array(), permissions: label.array() });
export type Profile = z.infer<typeof profile>;
export const login = z.object({ authorization_url: z.string().url(), state: label.min(16) });
export const tenantSwitch = z.object({ tenant_id: id });
export const message = z.object({ message: label });
export const status = z.object({ status: label, dependencies: z.record(label, z.object({ status: label,
  latency_ms: z.number().nullable().optional(), error: label.nullable().optional() })) });
export const liveHealth = z.object({ status: label });
export const system = z.object({ app: label, version: label, environment: label, status: label });

export const event = z.object({ event_id: id, tenant_id: id, actor_id: label, agent_id: id.nullable(), execution_id: id.nullable(),
  trace_id: label.regex(/^[0-9a-f]{32}$/), event_type: label.regex(/^[A-Z][A-Z0-9_]{1,79}$/), timestamp: moment,
  severity, decision: decision.nullable(), risk_score: score.nullable(), policy_version: label.nullable(), sequence: count,
  metadata: z.record(label, z.union([label, z.number(), z.boolean()])), previous_hash: label.regex(/^[0-9a-f]{64}$/),
  record_hash: label.regex(/^[0-9a-f]{64}$/) });
export type AuditEvent = z.infer<typeof event>;
export const events = z.object({ items: event.array(), next_cursor: id.nullable() });
export const trace = events.extend({ trace_id: label.regex(/^[0-9a-f]{32}$/) });

export function paginated<T extends z.ZodType>(item: T) {
  return z.object({ items: item.array(), total: count, page: count, page_size: count });
}
export const agent = z.object({ id, tenant_id: id, slug: label, name: label, status: label, model_profile_id: id.nullable(),
  risk: severity, last_heartbeat_at: moment.nullable(), requests_per_minute: count.nullable(), tokens_per_minute: count.nullable() });
export type Agent = z.infer<typeof agent>;
export const credentials = z.object({ id, name: label, scopes: label.array(), is_revoked: z.boolean(), expires_at: moment.nullable() });
export const newCredential = z.object({ api_key: label.min(1) });
export const rotation = z.object({ new_credential: newCredential });
export const execution = z.object({ id, status: label, decision: decision.nullable(), created_at: moment,
  run_id: id.nullable().optional(), tool_id: id.optional(), tool_version: label.optional(), completed_at: moment.nullable().optional() });
export const run = z.object({ id, agent_id: id, parent_run_id: id.nullable(), expires_at: moment, scopes: label.array(), capabilities: label.array() });
export const risk = z.object({ id, agent_id: id.nullable(), tool_name: label.nullable(), risk_score: score, severity, decision,
  hard_violation_triggered: z.boolean(), reasons: label.array(), policy_version: label, created_at: moment,
  signal_contributions: z.record(label, z.unknown()).array(), detector_availability: z.record(label, label), matched_rules: label.array() });
export const securityScan = z.object({ scan_id: id, disposition: label, detector_status: label, severity,
  threat_categories: label.array(), processing_time_ms: z.number(), created_at: moment });
export const securityScanDetail = securityScan.extend({ model_version: label, evidence: z.object({ rule_id: label, severity, chunk_index: z.number().int().nullable() }).array() });
export const dlpEvent = z.object({ event_id: id, scan_id: id, entity_type: label, classification, action_taken: dlpAction,
  target_type: label, score: z.number(), created_at: moment });
const dlpFindings = z.object({ finding_count: count, processing_time_ms: z.number(), findings: z.object({ entity_type: label, classification }).array() });
export const dlpResult = dlpFindings.extend({ status: label, highest_classification: classification.nullable(), action_taken: dlpAction });
export const redaction = dlpFindings.extend({ redacted_content: label });
export const approval = z.object({ id, tenant_id: id, execution_id: id, agent_id: id, tool_id: id,
  tool_version: label, destination: label.nullable(), policy_version: label, action_digest: label, status: label,
  risk_score: score, required_approvals: count, approver_ids: id.array(), requested_arguments: z.record(label, z.unknown()),
  expires_at: moment, resolved_at: moment.nullable(), consumed_at: moment.nullable(), created_at: moment });
const policyRule = z.object({ rule_id: label, name: label, scope: z.enum(['TENANT', 'AGENT', 'TOOL', 'PLATFORM_MANDATORY']),
  effect: z.enum(['ALLOW', 'DENY', 'REQUIRE_APPROVAL', 'MANDATORY_DENY']), priority: count,
  enabled: z.boolean(), conditions: z.record(label, z.unknown()), reason: label });
const ruleDefinition = z.object({ rules: policyRule.array() });
export const policy = z.object({ id, tenant_id: id, name: label, description: label, policy_type: label, target_type: label,
  priority: count, status: label, active_version: count.nullable(),
  versions: z.object({ id, version_number: count, is_active: z.boolean(), rule_definition: ruleDefinition, created_at: moment }).array() });
export const simulation = z.object({ decision, risk: z.object({ risk_score: score, severity }),
  policy: z.object({ matched_rules: label.array(), policy_version: label }) });
export const integration = z.object({ id, name: label, status: label, endpoint: label, health: label, checked_at: moment.nullable() });
export const candidate = z.object({ digest: label.regex(/^[0-9a-f]{64}$/), tool: z.object({ name: label, inputSchema: z.record(label, z.unknown()),
  outputSchema: z.record(label, z.unknown()).nullable().optional(), annotations: z.object({ readOnlyHint: z.boolean().optional() }).nullable().optional() }) });
export const catalog = integration.extend({ candidates: candidate.array() });
export const tool = z.object({ id, integration_id: id, name: label, risk: severity, input_schema: z.record(label, z.unknown()),
  output_schema: z.record(label, z.unknown()).nullable(), capability: label, requires_approval: z.boolean(), version: label });
export const member = z.object({ user_id: id, full_name: label, email: z.string().email(), role_id: id.nullable(), role_name: label.nullable(), status: label, joined_at: moment });
export const role = z.object({ id, name: label, description: label, permissions: label.array() });
export const workspaceDetails = tenant.extend({ status: label, slug: label, tier: label, created_at: moment });
export const modelProfile = z.object({ id, name: label, provider: label, approved: z.boolean() });
export const capability = z.object({ capability: label, enabled: z.boolean() });
export const incidentStatus = z.enum(['OPEN', 'INVESTIGATING', 'MITIGATED', 'RESOLVED']);
export const incidentSeverity = z.enum(['LOW', 'MEDIUM', 'HIGH', 'CRITICAL']);
export const incidentPriority = z.enum(['P1', 'P2', 'P3', 'P4']);
export const incident = z.object({ id, title: label, description: label, severity: incidentSeverity, status: incidentStatus,
  priority: incidentPriority, trigger_event_id: id.nullish(), owner_user_id: id.nullable(), resolution: label.nullable(),
  resolved_at: moment.nullable(), assigned_user_id: id.nullable(), created_at: moment, updated_at: moment });
export const incidentEntry = z.object({ id, kind: label, actor_id: id, note: label.nullable(), evidence_id: id.nullable(),
  details: z.record(label, label.nullable()), created_at: moment });
export const incidentTimeline = z.object({ items: incidentEntry.array(), has_more: z.boolean() });
export const consoleMetrics = z.object({ start: moment, end: moment, active_agents: count.nullable(), monitored_executions: count,
  blocked_executions: count, pending_approvals: count.nullable(), average_risk_score: score.nullable(), detections: count,
  detections_by_day: z.object({ day: label, count }).array(), detections_by_severity: z.partialRecord(severity, count),
  detections_by_source: z.record(label, count), execution_decisions: z.partialRecord(decision, count), policy_versions: count,
  mean_scan_latency_ms: z.number().nonnegative().nullable() });
const countMetric = z.object({ key: label, count });
const executionMetric = countMetric.extend({ blocked: count, average_risk: score });
const fraction = z.number().min(0).max(1).nullable();
export const modelEvaluation = z.object({ id, model_version: label, dataset_sha256: z.string().regex(/^[0-9a-f]{64}$/),
  true_positive: count, false_positive: count, true_negative: count, false_negative: count,
  precision: fraction, recall: fraction, false_positive_rate: fraction, created_at: moment });
export const intelligenceMetrics = consoleMetrics.extend({ allowed_executions: count, redacted_executions: count,
  redacted_dlp_scans: count, threat_categories: countMetric.array(), risk_distribution: countMetric.array(),
  agent_ranks: executionMetric.array().nullable(), tools: executionMetric.array().nullable(),
  policy_rule_matches: countMetric.array().nullable(), triggered_policies: countMetric.array().nullable(),
  mean_approval_turnaround_ms: z.number().nonnegative().nullable(),
  reviewed_approvals: count.nullable(), model_evaluations: modelEvaluation.array() });
export const alertSettings = z.object({ minimum_severity: severity, group_minutes: z.number().int().min(1).max(1440) });
export const securityAlert = z.object({ id, event_type: label, severity, agent_id: id.nullable(),
  first_event_id: id, last_event_id: id, last_event_at: moment, count, acknowledged_at: moment.nullable(),
  acknowledged_by: id.nullable(), webhook_status: z.enum(['SENDING', 'DELIVERED', 'UNCONFIRMED']).nullable(), created_at: moment, updated_at: moment });
export const securityAlerts = z.object({ items: securityAlert.array(), has_more: z.boolean(), webhook_available: z.boolean() });
export const baseline = z.object({ id, agent_id: id, version: count, algorithm_version: count, start: moment, end: moment,
  execution_count: count, statistics: z.record(label, z.object({ samples: count, upper_bound: count.nullable(), frequencies: z.record(label, count) })) });
export const assessment = z.object({ id, baseline_id: id, start: moment, end: moment, observations: z.object({
  signal: label, status: z.enum(['INSUFFICIENT_BASELINE', 'INSUFFICIENT_OBSERVATIONS', 'WITHIN_BASELINE', 'DEVIATION']),
  baseline_samples: count, observation_samples: count, observed: count.nullable(), upper_bound: count.nullable(),
  unseen_patterns: count,
}).array() });
