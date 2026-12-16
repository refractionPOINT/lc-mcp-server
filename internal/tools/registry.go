package tools

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"

	"github.com/mark3labs/mcp-go/mcp"
	"github.com/mark3labs/mcp-go/server"
	"github.com/refractionpoint/lc-mcp-go/internal/auth"
	"github.com/refractionpoint/lc-mcp-go/internal/gcs"
	"github.com/refractionpoint/lc-mcp-go/internal/metrics"
)

// ToolHandler is the function signature for MCP tool handlers
type ToolHandler func(ctx context.Context, args map[string]interface{}) (*mcp.CallToolResult, error)

// ToolRegistration holds a tool's metadata and handler.
// It supports both interface-based tools (via Tool field) and legacy struct-based tools
// (via individual fields). This dual support maintains backward compatibility while
// enabling migration to the cleaner interface-based architecture.
//
// When Tool is set, it takes precedence and the individual fields are ignored.
// Otherwise, the legacy fields are used for backward compatibility.
type ToolRegistration struct {
	// Tool is the interface-based tool implementation (preferred)
	// If set, this takes precedence over the legacy fields below
	Tool Tool

	// Legacy struct fields (kept for backward compatibility)
	// These are used when Tool is nil
	Name                   string
	Description            string
	Handler                ToolHandler
	Schema                 mcp.Tool
	Profile                string
	RequiresOID            bool // Whether tool requires an OID parameter in UID mode
	SkipsAIAgentPermission bool // Whether tool should bypass ai_agent.operate permission check
}

// Global tool registry
var registry = make(map[string]*ToolRegistration)

// Profile definitions matching Python implementation
var ProfileDefinitions = map[string][]string{
	"core": {
		"test_tool",
		"get_sensor_info",
		"list_sensors",
		"get_online_sensors",
		"is_online",
		"search_hosts",
		"list_sensor_tags",
		"who_am_i",
	},
	"historical_data": {
		"run_lcql_query",
		"run_lcql_query_free",
		"validate_lcql_query",
		"estimate_lcql_query",
		"analyze_lcql_query",
		"get_historic_events",
		"get_historic_detections",
		"get_detection",
		"search_iocs",
		"batch_search_iocs",
		"get_time_when_sensor_has_data",
		"get_event_by_atom",
		"get_atom_children",
		// Saved queries
		"list_saved_queries",
		"get_saved_query",
		"run_saved_query",
		"set_saved_query",
		"delete_saved_query",
		// Event schemas
		"get_event_schema",
		"get_event_schemas_batch",
		"get_event_types_with_schemas",
		"get_event_types_with_schemas_for_platform",
		// Platform info
		"get_platform_names",
		"list_with_platform",
		// Entity Pivot reads (User/Host identity across EDR, Email and Cloud Security)
		"cloudsec_entity_search",
		"cloudsec_entity_pivot",
		"cloudsec_entity_resolve",
		"cloudsec_entity_get",
		"cloudsec_entity_sightings",
		"cloudsec_entity_activity",
	},
	"historical_data_readonly": {
		// Same as historical_data but conceptually read-only
		"run_lcql_query",
		"run_lcql_query_free",
		"validate_lcql_query",
		"estimate_lcql_query",
		"analyze_lcql_query",
		"get_historic_events",
		"get_historic_detections",
		"get_detection",
		"search_iocs",
		"batch_search_iocs",
		"get_time_when_sensor_has_data",
		"get_event_by_atom",
		"get_atom_children",
		// Saved queries (read-only - excludes set/delete)
		"list_saved_queries",
		"get_saved_query",
		"run_saved_query",
		// Event schemas (read-only)
		"get_event_schema",
		"get_event_schemas_batch",
		"get_event_types_with_schemas",
		"get_event_types_with_schemas_for_platform",
		// Platform info (read-only)
		"get_platform_names",
		"list_with_platform",
		// Entity Pivot reads (User/Host identity across EDR, Email and Cloud Security)
		"cloudsec_entity_search",
		"cloudsec_entity_pivot",
		"cloudsec_entity_resolve",
		"cloudsec_entity_get",
		"cloudsec_entity_sightings",
		"cloudsec_entity_activity",
	},
	"live_investigation": {
		"get_processes",
		"get_process_modules",
		"get_process_strings",
		"yara_scan_process",
		"yara_scan_file",
		"yara_scan_directory",
		"yara_scan_memory",
		"get_network_connections",
		"get_os_version",
		"get_users",
		"get_services",
		"get_drivers",
		"get_autoruns",
		"get_packages",
		"get_registry_keys",
		"find_strings",
		"dir_list",
		"dir_find_hash",
		// Velociraptor DFIR
		"list_velociraptor_artifacts",
		"show_velociraptor_artifact",
		"collect_velociraptor_artifact",
		// Artifacts
		"list_artifacts",
		"get_artifact",
	},
	"threat_response": {
		"isolate_network",
		"rejoin_network",
		"is_isolated",
		"add_tag",
		"remove_tag",
		"delete_sensor",
		"reliable_tasking",
		"list_reliable_tasks",
		"delete_reliable_task",
		// --- MCP-parity additions ---
		"task_sensor",
		"memory_dump_sensor",
		"seal_sensor",
		"unseal_sensor",
		"mass_add_tag",
		"mass_remove_tag",
	},
	"fleet_management": {
		"list_installation_keys",
		"create_installation_key",
		"delete_installation_key",
		"list_cloud_sensors",
		"get_cloud_sensor",
		"set_cloud_sensor",
		"delete_cloud_sensor",
		// Organization URLs
		"get_org_urls",
		// Platform info
		"get_platform_names",
		"list_with_platform",
		// --- MCP-parity additions ---
		"find_sensors_by_tag",
		"wait_sensor_online",
		"export_sensors",
		"upgrade_sensors",
	},
	"detection_engineering": {
		"get_detection_rules",
		"get_historic_detections",
		"get_detection",
		// D&R General Rules
		"list_dr_general_rules",
		"get_dr_general_rule",
		"set_dr_general_rule",
		"delete_dr_general_rule",
		// D&R Managed Rules
		"list_dr_managed_rules",
		"get_dr_managed_rule",
		"set_dr_managed_rule",
		"delete_dr_managed_rule",
		// D&R validation
		"validate_dr_rule_components",
		// False Positive Rules
		"get_fp_rules",
		"get_fp_rule",
		"set_fp_rule",
		"delete_fp_rule",
		// MITRE ATT&CK
		"get_mitre_report",
		// Event schemas (for rule creation)
		"get_event_schema",
		"get_event_schemas_batch",
		"get_event_types_with_schemas",
		"get_event_types_with_schemas_for_platform",
		// --- MCP-parity additions ---
		"enable_dr_rule",
		"disable_dr_rule",
		"enable_fp_rule",
		"disable_fp_rule",
		"import_dr_rules",
		"list_dr_service_rules",
		"set_dr_service_rule",
		"delete_dr_service_rule",
		"test_dr_rule_events",
		"replay_dr_rule",
		"validate_usp_mapping",
	},
	"platform_admin": {
		// Organization Management
		"get_org_info",
		"get_usage_stats",
		"get_billing_details",
		"get_org_errors",
		"dismiss_org_error",
		"get_org_invoice_url",
		"get_sku_definitions",
		"create_org",
		"list_user_orgs",
		"get_org_oid_by_name",
		// User Management
		"list_org_users",
		"add_org_user",
		"remove_org_user",
		"get_users_permissions",
		"add_user_permission",
		"remove_user_permission",
		"set_user_role",
		// Group Management
		"list_groups",
		"list_groups_detailed",
		"create_group",
		"get_group_info",
		"delete_group",
		"add_group_member",
		"remove_group_member",
		"add_group_owner",
		"remove_group_owner",
		"set_group_permissions",
		"add_org_to_group",
		"remove_org_from_group",
		// Outputs
		"list_outputs",
		"add_output",
		"delete_output",
		// Secrets
		"list_secrets",
		"get_secret",
		"set_secret",
		"delete_secret",
		// Lookups
		"list_lookups",
		"get_lookup",
		"set_lookup",
		"delete_lookup",
		"query_lookup",
		// Playbooks
		"list_playbooks",
		"get_playbook",
		"set_playbook",
		"delete_playbook",
		// External Adapters
		"list_external_adapters",
		"get_external_adapter",
		"set_external_adapter",
		"delete_external_adapter",
		// Extensions
		"list_extension_configs",
		"get_extension_config",
		"get_extension_schema",
		"set_extension_config",
		"delete_extension_config",
		"subscribe_to_extension",
		"unsubscribe_from_extension",
		"list_extension_subscriptions",
		// Hive Rules
		"list_rules",
		"get_rule",
		"set_rule",
		"delete_rule",
		// Saved Queries
		"list_saved_queries",
		"get_saved_query",
		"run_saved_query",
		"set_saved_query",
		"delete_saved_query",
		// API Keys
		"list_api_keys",
		"create_api_key",
		"delete_api_key",
		// Payloads
		"list_payloads",
		"create_payload",
		"get_payload",
		"delete_payload",
		// Org Notes
		"list_org_notes",
		"get_org_note",
		"set_org_note",
		"delete_org_note",
		// SOPs (Standard Operating Procedures)
		"list_sops",
		"get_sop",
		"set_sop",
		"delete_sop",
		// AI Skills (documents in the ai_skill hive)
		"list_ai_skills",
		"get_ai_skill",
		"set_ai_skill",
		"delete_ai_skill",
		// --- MCP-parity additions ---
		"vulnerability_query_cves",
		"vulnerability_get_cve",
		"vulnerability_cve_hosts",
		"vulnerability_cve_packages",
		"vulnerability_host_packages",
		"vulnerability_query_endpoints",
		"vulnerability_dashboard",
		"vulnerability_epss_history",
		"vulnerability_snapshot_list",
		"vulnerability_list_finding_resolutions",
		"vulnerability_set_finding_resolution",
		"vulnerability_bulk_set_finding_resolution",
		"vulnerability_scan",
		"vulnerability_reset_asset_findings",
		"request_feedback_approval",
		"request_feedback_ack",
		"request_feedback_question",
		"list_feedback_channels",
		"add_feedback_channel",
		"remove_feedback_channel",
		"list_audit_logs",
		"get_quota_usage",
		"set_org_quota",
		"get_billing_status",
		"list_billing_plans",
		"get_pricing",
		"estimate_cost",
		"get_org_value",
		"set_org_value",
		"rename_org",
		"set_org_description",
		"get_org_delete_confirmation",
		"delete_org",
		"resolve_arl",
		"list_available_extensions",
		"rekey_extension",
		"get_installation_key",
		"enable_secret",
		"disable_secret",
		"get_group_logs",
		"extension_request",
		"get_hive_schema",
		"validate_hive_record",
		"set_hive_record_enabled",
		"set_hive_record_tags",
		"set_hive_record_comment",
		"rename_hive_record",
		"enable_adapter",
		"disable_adapter",
		"set_adapter_tags",
		"get_adapter_schema",
		"get_adapter_sensors",
		"reset_event_schemas",
	},
	"ai_powered": {
		// AI-powered generation tools (to be implemented)
		"generate_lcql_query",
		"generate_dr_rule_detection",
		"generate_dr_rule_respond",
		"generate_sensor_selector",
		"generate_python_playbook",
		"generate_detection_summary",
		// --- MCP-parity additions ---
		"start_ai_session",
		"list_ai_sessions",
		"get_ai_session",
		"get_ai_session_history",
		"terminate_ai_session",
		"list_ai_usage",
		"get_ai_usage",
		"list_ai_chats",
		"get_ai_chat",
		"get_ai_chat_history",
		"set_ai_memory",
		"delete_ai_memory",
	},
	"api_access": {
		// Meta-tool for calling other tools
		"lc_call_tool",
	},
	"investigation_management": {
		// Investigation tools for incident response investigations
		"expand_investigation",
		"list_investigations",
		"get_investigation",
		"set_investigation",
		"delete_investigation",
		// --- MCP-parity additions ---
		"create_case",
		"list_cases",
		"get_case",
		"update_case",
		"add_case_note",
		"list_case_entities",
		"search_case_entities",
		"add_case_entity",
		"add_case_detection",
		"add_case_telemetry",
		"add_case_artifact",
		"get_case_dashboard",
		"get_case_report",
		"bulk_update_cases",
		"merge_cases",
	},
	"cloud_security": {
		"cloudsec_code_status",
		"cloudsec_code_sbom",
		"cloudsec_code_image_repos",
		"cloudsec_code_image_repo_facets",
		"cloudsec_code_images",
		"cloudsec_code_image",
		"cloudsec_list_compliance_runs",
		"cloudsec_list_compliance_attestations",
		"cloudsec_list_compliance_events",
		"cloudsec_export_compliance_run",
		"cloudsec_list_compliance_schedules",
		"cloudsec_get_azure_scope_hierarchy",
		"cloudsec_code_iac_map_status",
		"cloudsec_code_iac_map_extract",
		"cloudsec_mint_m365_certificate",
		"cloudsec_code_rescan",
		"cloudsec_code_pr_check",
		"cloudsec_code_webhook",
		"cloudsec_code_ingest",
		"cloudsec_code_iac_map_push",
		"cloudsec_create_compliance_run",
		"cloudsec_create_compliance_attestation",
		"cloudsec_set_compliance_schedule",
		// Posture summary / trends
		"cloudsec_get_overview",
		"cloudsec_get_risk_trend",
		"cloudsec_list_changes",
		"cloudsec_get_scan_status",
		"cloudsec_get_topology",
		"cloudsec_list_chokepoints",
		// Findings worklist
		"cloudsec_list_findings",
		"cloudsec_get_finding_facets",
		"cloudsec_get_finding",
		"cloudsec_list_finding_classes",
		"cloudsec_list_attack_paths",
		"cloudsec_list_finding_causes",
		// Identity / CIEM
		"cloudsec_get_public_access",
		"cloudsec_get_identity",
		"cloudsec_get_identity_facets",
		"cloudsec_list_identities",
		// Inventory / data security / resources / graph
		"cloudsec_list_inventory",
		"cloudsec_get_inventory_facets",
		"cloudsec_get_data_security_facets",
		"cloudsec_list_data_stores",
		"cloudsec_get_resource",
		"cloudsec_get_graph_neighbors",
		"cloudsec_list_queries",
		// Compliance
		"cloudsec_get_compliance_report",
		"cloudsec_list_compliance_frameworks",
		"cloudsec_list_compliance_assignments",
		// CAASM (third-party asset attack surface)
		"cloudsec_list_caasm_assets",
		"cloudsec_list_caasm_coverage",
		"cloudsec_get_caasm_policy",
		"cloudsec_get_provider_manifests",
		// Policy authoring aids (read-only previews)
		"cloudsec_get_policy_vocabulary",
		"cloudsec_suggest_policy_values",
		"cloudsec_simulate_resource_match",
		"cloudsec_simulate_finding_match",
		"cloudsec_run_query",
		// Sensor <-> cloud asset resolution
		"cloudsec_resolve_sensors",
		"cloudsec_resolve_assets",
		"cloudsec_entity_search",
		"cloudsec_entity_pivot",
		"cloudsec_entity_resolve",
		"cloudsec_entity_get",
		"cloudsec_entity_sightings",
		"cloudsec_entity_activity",
		// Runtime package evidence (CS-15): the on-demand five-rung check.
		"cloudsec_check_finding_runtime",
		// CSV export
		"cloudsec_export_csv",
		// Free tier / fleet (multi-org)
		"cloudsec_get_free_tier_status",
		"cloudsec_get_fleet_overview",
		// Finding triage writes (cloudsec.set)
		"cloudsec_set_finding_status",
		"cloudsec_bulk_set_finding_status",
		"cloudsec_set_finding_owner",
		"cloudsec_set_finding_ticket",
		// Chokepoint dismissal
		"cloudsec_dismiss_chokepoint",
		"cloudsec_restore_chokepoint",
		// CAASM policy / ingest
		"cloudsec_set_caasm_policy",
		"cloudsec_ingest_caasm_records",
		// Provider credential preflight
		"cloudsec_test_provider",
		// AppSec code lane (repository scanning)
		"cloudsec_code_repos",
		"cloudsec_code_findings",
		"cloudsec_code_capabilities",
		"cloudsec_code_fixes",
		"cloudsec_code_scan_local",
		"cloudsec_code_autofix",
		"cloudsec_code_provenance",
		"cloudsec_code_provenance_push",
		"cloudsec_get_finding_evidence_chain",
		"cloudsec_get_code_coverage",
		"cloudsec_get_code_impact",
		"cloudsec_list_remediations",
		"cloudsec_get_remediation",
		"cloudsec_create_remediation",
		"cloudsec_decide_remediation",
	},
	"cloud_security_readonly": {
		"cloudsec_code_status",
		"cloudsec_code_sbom",
		"cloudsec_code_image_repos",
		"cloudsec_code_image_repo_facets",
		"cloudsec_code_images",
		"cloudsec_code_image",
		"cloudsec_list_compliance_runs",
		"cloudsec_list_compliance_attestations",
		"cloudsec_list_compliance_events",
		"cloudsec_export_compliance_run",
		"cloudsec_list_compliance_schedules",
		"cloudsec_get_azure_scope_hierarchy",
		// The cloudsec.get subset: every read plus the CSV export. Excludes all
		// writes and set-gated or local-only tools, including cloudsec_test_provider (a probe,
		// but gated on cloudsec.set because testing a credential is as
		// sensitive as saving one).
		// Posture summary / trends
		"cloudsec_get_overview",
		"cloudsec_get_risk_trend",
		"cloudsec_list_changes",
		"cloudsec_get_scan_status",
		"cloudsec_get_topology",
		"cloudsec_list_chokepoints",
		// Findings worklist
		"cloudsec_list_findings",
		"cloudsec_get_finding_facets",
		"cloudsec_get_finding",
		"cloudsec_list_finding_classes",
		"cloudsec_list_attack_paths",
		"cloudsec_list_finding_causes",
		// Identity / CIEM
		"cloudsec_get_public_access",
		"cloudsec_get_identity",
		"cloudsec_get_identity_facets",
		"cloudsec_list_identities",
		// Inventory / data security / resources / graph
		"cloudsec_list_inventory",
		"cloudsec_get_inventory_facets",
		"cloudsec_get_data_security_facets",
		"cloudsec_list_data_stores",
		"cloudsec_get_resource",
		"cloudsec_get_graph_neighbors",
		"cloudsec_list_queries",
		// Compliance
		"cloudsec_get_compliance_report",
		"cloudsec_list_compliance_frameworks",
		"cloudsec_list_compliance_assignments",
		// CAASM (third-party asset attack surface)
		"cloudsec_list_caasm_assets",
		"cloudsec_list_caasm_coverage",
		"cloudsec_get_caasm_policy",
		"cloudsec_get_provider_manifests",
		// Policy authoring aids (read-only previews)
		"cloudsec_get_policy_vocabulary",
		"cloudsec_suggest_policy_values",
		"cloudsec_simulate_resource_match",
		"cloudsec_simulate_finding_match",
		"cloudsec_run_query",
		// Sensor <-> cloud asset resolution
		"cloudsec_resolve_sensors",
		"cloudsec_resolve_assets",
		"cloudsec_entity_search",
		"cloudsec_entity_pivot",
		"cloudsec_entity_resolve",
		"cloudsec_entity_get",
		"cloudsec_entity_sightings",
		"cloudsec_entity_activity",
		// Runtime package evidence (CS-15): the on-demand five-rung check.
		"cloudsec_check_finding_runtime",
		// CSV export
		"cloudsec_export_csv",
		// Free tier / fleet (multi-org)
		"cloudsec_get_free_tier_status",
		"cloudsec_get_fleet_overview",
		// AppSec code lane reads. cloudsec_code_scan_local is excluded: it can PUSH a
		// report (ingest=true), and cloudsec_code_autofix is excluded because it is a
		// declared non-read.
		"cloudsec_code_repos",
		"cloudsec_code_findings",
		"cloudsec_code_capabilities",
		"cloudsec_code_fixes",
		"cloudsec_code_provenance",
		"cloudsec_get_finding_evidence_chain",
		"cloudsec_get_code_coverage",
		"cloudsec_get_code_impact",
		"cloudsec_list_remediations",
		"cloudsec_get_remediation",
	},
	"email_security": {
		// Email Security reads, triage and explicitly requested provider actions.
		"mailsec_get_coverage",
		"mailsec_list_messages",
		"mailsec_get_message",
		"mailsec_get_message_eml",
		"mailsec_list_similar_messages",
		"mailsec_list_verdict_revisions",
		"mailsec_revise_verdict",
		"mailsec_act_on_message",
		"mailsec_list_campaigns",
		"mailsec_get_campaign",
		"mailsec_preview_campaign_action",
		"mailsec_act_on_campaign",
		"mailsec_preview_bulk_action",
		"mailsec_execute_bulk_action",
		"mailsec_get_bulk_action",
		"mailsec_get_sender_profile",
		"mailsec_get_action",
		"mailsec_analyze",
		"mailsec_list_reports",
		"mailsec_get_report",
		"mailsec_resolve_report",
		"mailsec_reopen_report",
		"mailsec_validate_rule",
		"mailsec_backtest_rule",
		"mailsec_test_connection",
		"mailsec_get_onboarding",
		"mailsec_prepare_tenant_purge",
		"mailsec_purge_tenant",
		// Entity Pivot reads (User/Host identity across EDR, Email and Cloud Security)
		"cloudsec_entity_search",
		"cloudsec_entity_pivot",
		"cloudsec_entity_resolve",
		"cloudsec_entity_get",
		"cloudsec_entity_sightings",
		"cloudsec_entity_activity",
	},
	"email_security_readonly": {
		// mailsec.get-only tools; elevated reads remain in the full profile.
		"mailsec_get_coverage",
		"mailsec_list_messages",
		"mailsec_get_message",
		"mailsec_list_similar_messages",
		"mailsec_list_verdict_revisions",
		"mailsec_list_campaigns",
		"mailsec_get_campaign",
		"mailsec_preview_bulk_action",
		"mailsec_get_bulk_action",
		"mailsec_get_sender_profile",
		"mailsec_get_action",
		"mailsec_analyze",
		"mailsec_list_reports",
		"mailsec_get_report",
		"mailsec_validate_rule",
		"mailsec_backtest_rule",
		"mailsec_get_onboarding",
		// Entity Pivot reads (User/Host identity across EDR, Email and Cloud Security)
		"cloudsec_entity_search",
		"cloudsec_entity_pivot",
		"cloudsec_entity_resolve",
		"cloudsec_entity_get",
		"cloudsec_entity_sightings",
		"cloudsec_entity_activity",
	},
	"deception": {
		// Deception (ext-deception): configuration, plan and deploy, decoys and hosts, coverage, test-fire, hits, readers, drops and uninstall.
		"deception_list_kinds",
		"deception_plan",
		"deception_deploy",
		"deception_rollout_status",
		"deception_restore_rules",
		"deception_list_decoys",
		"deception_list_hosts",
		"deception_verify_decoys",
		"deception_rotate_decoys",
		"deception_remove_decoys",
		"deception_get_coverage",
		"deception_test_fire",
		"deception_list_test_runs",
		"deception_list_test_paths",
		"deception_list_hits",
		"deception_get_fleet_summary",
		"deception_list_readers",
		"deception_uninstall",
		"deception_get_uninstall_status",
		"deception_create_drop",
		"deception_list_drops",
		"deception_get_drop",
		"deception_update_drop",
		"deception_rotate_drop",
		"deception_delete_drop",
		"deception_draft_drop_document",
		"deception_get_config",
		"deception_set_config",
	},
	"deception_readonly": {
		// Deception reads: configuration, plan, coverage, decoys, hosts, tests, hits, readers and drops. No writes, and no drop paste values (deception_get_drop).
		"deception_list_kinds",
		"deception_plan",
		"deception_rollout_status",
		"deception_list_decoys",
		"deception_list_hosts",
		"deception_get_coverage",
		"deception_list_test_runs",
		"deception_list_test_paths",
		"deception_list_hits",
		"deception_get_fleet_summary",
		"deception_list_readers",
		"deception_get_uninstall_status",
		"deception_list_drops",
		"deception_draft_drop_document",
		"deception_get_config",
	},
	"mitigation": {
		// Mitigations (ext-mitigation): exposure, catalog, records, validation, proposals and their decisions, monitoring, removal and configuration.
		"mitigation_get_status",
		"mitigation_get_pipeline",
		"mitigation_list_proposals",
		"mitigation_get_catalog",
		"mitigation_get_catalog_status",
		"mitigation_get_exposure",
		"mitigation_get_exposure_summary",
		"mitigation_get_authoring_kit",
		"mitigation_validate_record",
		"mitigation_audit",
		"mitigation_propose",
		"mitigation_approve",
		"mitigation_reject",
		"mitigation_test_monitor",
		"mitigation_promote",
		"mitigation_remove",
		"mitigation_request_precheck",
		"mitigation_request_draft",
		"mitigation_tick",
		"mitigation_list_records",
		"mitigation_get_record",
		"mitigation_set_record",
		"mitigation_delete_record",
		"mitigation_install_catalog_record",
		"mitigation_set_record_status",
		"mitigation_get_config",
		"mitigation_set_config",
	},
	"mitigation_readonly": {
		// Mitigations reads: status, pipeline, proposals, catalog, exposure, authoring kit, record validation, records and configuration.
		"mitigation_get_status",
		"mitigation_get_pipeline",
		"mitigation_list_proposals",
		"mitigation_get_catalog",
		"mitigation_get_catalog_status",
		"mitigation_get_exposure",
		"mitigation_get_exposure_summary",
		"mitigation_get_authoring_kit",
		"mitigation_validate_record",
		"mitigation_list_records",
		"mitigation_get_record",
		"mitigation_get_config",
	},
	"app_control": {
		// Application Control and Network Control (ext-app-control): policies and rules (four hives), event-collection status, Observations and allowing observed applications.
		"app_control_get_status",
		"app_control_list_observations",
		"app_control_get_observation",
		"app_control_list_observation_hosts",
		"app_control_get_observation_summary",
		"app_control_get_readiness",
		"app_control_list_signers",
		"app_control_set_observation_status",
		"app_control_allow_observations",
		"app_control_list_policies",
		"app_control_get_policy",
		"app_control_set_policy",
		"app_control_delete_policy",
		"app_control_list_rules",
		"app_control_get_rule",
		"app_control_set_rule",
		"app_control_delete_rule",
		"network_control_list_policies",
		"network_control_get_policy",
		"network_control_set_policy",
		"network_control_delete_policy",
		"network_control_list_rules",
		"network_control_get_rule",
		"network_control_set_rule",
		"network_control_delete_rule",
	},
	"app_control_readonly": {
		// Application Control and Network Control reads: policies, rules, status and Observations.
		"app_control_get_status",
		"app_control_list_observations",
		"app_control_get_observation",
		"app_control_list_observation_hosts",
		"app_control_get_observation_summary",
		"app_control_get_readiness",
		"app_control_list_signers",
		"app_control_list_policies",
		"app_control_get_policy",
		"app_control_list_rules",
		"app_control_get_rule",
		"network_control_list_policies",
		"network_control_get_policy",
		"network_control_list_rules",
		"network_control_get_rule",
	},
	"workflows": {
		// Workflows (WORKFLOWS_ENABLED): author, test, store and run workflows. No approvals or policy writes.
		"workflow_catalog",
		"workflow_validate",
		"workflow_simulate",
		"workflow_import_story",
		"workflow_list",
		"workflow_get",
		"workflow_set",
		"workflow_rollback",
		"workflow_delete",
		"workflow_policy_list",
		"workflow_policy_get",
		"workflow_start_run",
		"workflow_list_runs",
		"workflow_get_run",
		"workflow_replay_run",
		"workflow_cancel_run",
		"workflow_recover_run",
		"workflow_signal_run",
		"workflow_impact",
		"workflow_operations",
		"workflow_list_reviews",
		"workflow_add_review",
		"workflow_reconcile_run",
		"workflow_list_monitors",
		"workflow_library_list",
		"workflow_library_get",
		"workflow_library_set",
		"workflow_library_delete",
		"workflow_connection_list",
		"workflow_connection_get",
		"workflow_table_list",
		"workflow_table_get",
	},
	"workflows_approval": {
		"workflow_list_runs",
		"workflow_get_run",
		"workflow_decide",
	},
	"workflows_readonly": {
		// Workflows reads: definitions, policies and runs.
		"workflow_list",
		"workflow_get",
		"workflow_policy_list",
		"workflow_policy_get",
		"workflow_list_runs",
		"workflow_get_run",
		"workflow_operations",
		"workflow_list_reviews",
		"workflow_list_monitors",
		"workflow_library_list",
		"workflow_library_get",
		"workflow_connection_list",
		"workflow_connection_get",
		"workflow_table_list",
		"workflow_table_get",
	},
	"workflows_policy": {
		// Workflow policies: review definitions and write the policies that let them run.
		"workflow_list",
		"workflow_get",
		"workflow_validate",
		"workflow_policy_list",
		"workflow_policy_get",
		"workflow_policy_set",
		"workflow_policy_delete",
		"workflow_list_reviews",
		"workflow_decide_review",
		"workflow_check_connection",
		"workflow_library_list",
		"workflow_library_get",
		"workflow_connection_list",
		"workflow_connection_get",
		"workflow_connection_set",
		"workflow_connection_delete",
		"workflow_table_list",
		"workflow_table_get",
		"workflow_table_set",
		"workflow_table_delete",
	},
}

// RegisterTool adds a tool to the registry
func RegisterTool(reg *ToolRegistration) {
	registry[reg.Name] = reg
}

// UnregisterTool removes a tool from the registry.
//
// Registration happens in package init() and the registry is read-only once the
// server is serving; this exists so a test in another package can clean up a
// tool it registered.
func UnregisterTool(name string) {
	delete(registry, name)
}

// GetTool retrieves a tool from the registry
func GetTool(name string) (*ToolRegistration, bool) {
	tool, ok := registry[name]
	return tool, ok
}

// GetAllRegisteredToolNames returns a list of all tool names currently registered.
// This is useful for testing and validation purposes.
//
// Returns:
//   - []string: List of all registered tool names
func GetAllRegisteredToolNames() []string {
	names := make([]string, 0, len(registry))
	for name := range registry {
		names = append(names, name)
	}
	return names
}

// GetToolsForProfile returns all tool names for a given profile
func GetToolsForProfile(profile string) []string {
	if profile == "all" {
		// Return all tools from all profiles
		allTools := make(map[string]bool)
		for _, tools := range ProfileDefinitions {
			for _, tool := range tools {
				allTools[tool] = true
			}
		}
		result := make([]string, 0, len(allTools))
		for tool := range allTools {
			result = append(result, tool)
		}
		return result
	}

	tools, ok := ProfileDefinitions[profile]
	if !ok {
		return []string{}
	}
	// Copy: ProfileDefinitions is process-global and shared by every tenant's
	// request, so handing out its backing array would let any caller that
	// appends to the result change the tool list every other tenant sees.
	return slices.Clone(tools)
}

// ValidateToolNames checks if all provided tool names exist in the registry
// Returns error with list of invalid tools if any are found
func ValidateToolNames(toolNames []string) error {
	var invalidTools []string
	for _, name := range toolNames {
		if _, exists := registry[name]; !exists {
			invalidTools = append(invalidTools, name)
		}
	}
	if len(invalidTools) > 0 {
		return fmt.Errorf("invalid tool names: %s", strings.Join(invalidTools, ", "))
	}
	return nil
}

// IsUIDMode checks if the auth mode supports OID switching
func IsUIDMode(authMode auth.AuthMode) bool {
	return authMode == auth.AuthModeUIDKey || authMode == auth.AuthModeUIDOAuth
}

// AddOIDToToolSchema adds the OID parameter to a tool's input schema
// This function creates a deep copy of the schema to avoid modifying shared state
// If the tool's base schema already defines "oid" as optional (in properties but not required),
// that choice is respected. Otherwise, "oid" is added as a required parameter.
func AddOIDToToolSchema(tool mcp.Tool) mcp.Tool {
	schema := tool.InputSchema

	// Check if OID was already in the original schema's required list
	oidInOriginalRequired := false
	for _, req := range schema.Required {
		if req == "oid" {
			oidInOriginalRequired = true
			break
		}
	}

	// Check if OID exists in original properties
	_, oidInOriginalProperties := schema.Properties["oid"]

	// Deep copy Properties map to avoid modifying the original
	newProperties := make(map[string]any, len(schema.Properties)+1)
	for k, v := range schema.Properties {
		newProperties[k] = v
	}

	// Add OID parameter if not already present in properties
	if !oidInOriginalProperties {
		newProperties["oid"] = map[string]any{
			"type":        "string",
			"description": "Organization ID",
		}
	}

	// Deep copy Required slice to avoid modifying the original
	newRequired := make([]string, len(schema.Required))
	copy(newRequired, schema.Required)

	// Determine if we should add "oid" to required list:
	// - If oid was in original required → keep it required
	// - If oid was in original properties but NOT required → keep it optional (tool's choice)
	// - If oid was NOT in original schema at all → add as required (default behavior)
	shouldAddOIDToRequired := oidInOriginalRequired || !oidInOriginalProperties

	if shouldAddOIDToRequired {
		// Check if "oid" is not already in the new required list
		oidAlreadyInNewRequired := false
		for _, req := range newRequired {
			if req == "oid" {
				oidAlreadyInNewRequired = true
				break
			}
		}
		if !oidAlreadyInNewRequired {
			newRequired = append(newRequired, "oid")
		}
	}

	// Create new schema with copied data
	newSchema := schema
	newSchema.Properties = newProperties
	newSchema.Required = newRequired

	// Return new tool with modified schema
	newTool := tool
	newTool.InputSchema = newSchema
	return newTool
}

// AddToolsToServer adds all tools for a profile to an MCP server.
// It supports both interface-based and legacy struct-based tools.
func AddToolsToServer(s *server.MCPServer, profile string, authMode auth.AuthMode) error {
	toolNames := GetToolsForProfile(profile)
	isUIDMode := IsUIDMode(authMode)

	for _, name := range toolNames {
		reg, ok := GetTool(name)
		if !ok {
			// Tool not implemented yet - skip silently
			continue
		}

		schema := reg.ToolSchema()

		// Dynamically add OID parameter if tool requires it and we're in UID mode
		if reg.NeedsOID() && isUIDMode {
			schema = AddOIDToToolSchema(schema)
		}

		// Wrap handler to convert between MCP request and our handler signature
		wrappedHandler := wrapHandler(reg, isUIDMode)

		// Add tool to server
		s.AddTool(schema, wrappedHandler)
	}

	return nil
}

// wrapHandler converts our ToolHandler to mcp-go's expected signature,
// handles OID switching for tools that require it, and wraps large results with GCS if available.
// It supports both interface-based and legacy struct-based tools.
func wrapHandler(reg *ToolRegistration, isUIDMode bool) func(context.Context, mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	return func(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		// Extract arguments using the method
		args := request.GetArguments()

		requiresOID := reg.NeedsOID()
		toolName := reg.ToolName()

		// Automatically handle OID switching for tools that require it in UID mode
		if requiresOID {
			// Resolve the OID the call will actually execute against: the explicit
			// argument when the caller can switch orgs, otherwise the OID already
			// pinned on the auth context. The ai_agent.operate check keys off that
			// effective OID so that omitting the argument cannot bypass it.
			effectiveOID := ""
			if oidParam, ok := args["oid"].(string); ok && oidParam != "" && isUIDMode {
				var err error
				// Pass nil logger - WithOID will use slog.Default() as fallback
				ctx, err = auth.WithOID(ctx, oidParam, nil)
				if err != nil {
					return mcp.NewToolResultError(fmt.Sprintf("failed to switch OID: %v", err)), nil
				}
				effectiveOID = oidParam
			} else if authCtx, err := auth.FromContext(ctx); err == nil {
				effectiveOID = authCtx.OID
			}

			// This ensures organizations can block AI agent access whatever the auth
			// mode. Skip the check for tools marked with SkipsAIAgentPermission, and
			// for genuinely org-less contexts (the call fails downstream anyway).
			if effectiveOID != "" && !reg.SkipsAIAgentPermissionCheck() {
				if err := CheckAIAgentPermission(ctx, effectiveOID); err != nil {
					return mcp.NewToolResultError(err.Error()), nil
				}
			}
		}

		// Call the appropriate handler (interface or legacy)
		result, err := reg.Invoke(ctx, args)

		if err != nil {
			return result, err
		}

		// Record operation metrics (for STDIO mode)
		if metricsManager := metrics.GetManager(ctx); metricsManager != nil {
			if authCtx, authErr := auth.FromContext(ctx); authErr == nil {
				metricsManager.RecordOperation(authCtx)
			}
		}

		// Try to wrap large results with GCS
		wrappedResult := gcs.WrapMCPResult(ctx, result, toolName)

		// Type assert back to *mcp.CallToolResult
		if mcpResult, ok := wrappedResult.(*mcp.CallToolResult); ok {
			return mcpResult, nil
		}

		// If type assertion fails, return original
		return result, nil
	}
}

// The accessors below resolve a registration's metadata from the interface-based
// tool when one is set, falling back to the legacy struct fields otherwise. Every
// consumer should go through them rather than reading the struct fields directly,
// so interface-based tools behave identically on all code paths.

// ToolName returns the tool's name.
func (reg *ToolRegistration) ToolName() string {
	if reg.Tool != nil {
		return reg.Tool.Name()
	}
	return reg.Name
}

// ToolSchema returns the tool's MCP schema.
//
// The behaviour hints (readOnly, destructive, idempotent, openWorld) always come
// from the central classification table; see Annotation.
func (reg *ToolRegistration) ToolSchema() mcp.Tool {
	return withAnnotations(reg.declaredSchema(), reg.ToolName())
}

// declaredSchema returns the schema exactly as the tool declares it, before the
// central annotation table is applied.
func (reg *ToolRegistration) declaredSchema() mcp.Tool {
	if reg.Tool != nil {
		return reg.Tool.Schema()
	}
	return reg.Schema
}

// NeedsOID returns true if the tool requires an OID parameter in UID mode.
func (reg *ToolRegistration) NeedsOID() bool {
	if reg.Tool != nil {
		return reg.Tool.RequiresOID()
	}
	return reg.RequiresOID
}

// SkipsAIAgentPermissionCheck returns true if the tool should bypass the
// ai_agent.operate check.
func (reg *ToolRegistration) SkipsAIAgentPermissionCheck() bool {
	if reg.Tool != nil {
		return reg.Tool.SkipsAIAgentPermission()
	}
	return reg.SkipsAIAgentPermission
}

// Invoke runs the tool's handler.
func (reg *ToolRegistration) Invoke(ctx context.Context, args map[string]interface{}) (*mcp.CallToolResult, error) {
	handle := reg.Handler
	if reg.Tool != nil {
		handle = reg.Tool.Handle
	}
	result, err := handle(ctx, args)
	explainTooLarge(result)
	return result, err
}

// tooLargeText is in the error of every API answer refused for its size: by the
// SDK (lc.ResponseTooLargeError) and by this server (largebody.TooLargeError),
// and by the product API clients.
var tooLargeText = []string{"the response is larger than the limit of ", "response exceeded "}

// tooLargeNote tells the caller what that means.
const tooLargeNote = "The request was carried out, but its answer is too large to return. " +
	"To get an answer, ask for less: narrow the filters, the time range or the page size."

// explainTooLarge adds tooLargeNote to an error result that needs it. It is done
// here, on the text, because any tool can meet such an answer, and each puts
// errors into its result in its own way.
func explainTooLarge(result *mcp.CallToolResult) {
	if result == nil || !result.IsError {
		return
	}
	for i, c := range result.Content {
		text, ok := c.(mcp.TextContent)
		tooLarge := func(s string) bool { return strings.Contains(text.Text, s) }
		// An indirect dispatch comes through here twice.
		if ok && slices.ContainsFunc(tooLargeText, tooLarge) && !strings.Contains(text.Text, tooLargeNote) {
			text.Text += ". " + tooLargeNote
			result.Content[i] = text
		}
	}
}

// aiAgentOperateDocsURL documents the ai_agent.operate permission and how to grant it.
const aiAgentOperateDocsURL = "https://docs.limacharlie.io/8-reference/permissions/#ai_agentoperate-allow-agent-access-to-an-organization"

// aiAgentOperateDenied is the refusal a caller sees when the organization has not
// granted ai_agent.operate to the identity it authenticated as.
//
// It is read by the model on the other end of the MCP connection, and usually
// relayed to a person who sees only that, so it states the cause and the fix in
// full. The case it has to explain is a user who checks their permissions in the
// organization, finds the tool's own permission (sensor.list, org.get) granted, and
// cannot see why the call is refused.
func aiAgentOperateDenied(oid string) error {
	return fmt.Errorf("access denied: this LimaCharlie identity does not have the 'ai_agent.operate' permission in organization %s. "+
		"Organization-scoped MCP tools need it in addition to the tool's own permission (for example sensor.list for listing sensors), "+
		"so having the tool's own permission is not enough. "+
		"An owner or administrator of the organization can grant 'ai_agent.operate' to this user or API key. See %s", oid, aiAgentOperateDocsURL)
}

// CheckAIAgentPermission verifies that the current credentials have the ai_agent.operate
// permission for the specified organization. This ensures that API keys/JWTs are
// explicitly authorized for AI agent operations. Every transport (HTTP, stdio and
// indirect dispatch) runs this one check, so they refuse with the same message.
//
// Returns nil if:
//   - Permission checking is disabled (no permission cache in context)
//   - Enforcement is disabled via context
//   - The credential has the ai_agent.operate permission for the OID
//
// Returns an error if the permission check fails or permission is denied.
func CheckAIAgentPermission(ctx context.Context, oid string) error {
	// Check if permission enforcement is enabled
	if !auth.IsPermissionEnforcementEnabled(ctx) {
		return nil
	}

	// Get permission cache from context
	permCache := auth.GetPermissionCache(ctx)
	if permCache == nil {
		// Permission checking not configured - allow by default
		return nil
	}

	// Get organization to call WhoAmI
	org, err := GetOrganization(ctx)
	if err != nil {
		return fmt.Errorf("permission check failed: could not verify the 'ai_agent.operate' permission in organization %s: %w", oid, err)
	}

	// Check for ai_agent.operate permission
	hasPermission, err := permCache.CheckPermission(ctx, org, oid, "ai_agent.operate")
	if err != nil {
		return fmt.Errorf("permission check failed: could not verify the 'ai_agent.operate' permission in organization %s: %w", oid, err)
	}

	if !hasPermission {
		return aiAgentOperateDenied(oid)
	}

	return nil
}

// RequireAIAgentAccessToOrg runs the ai_agent.operate check against an
// organization a tool acts on through an argument, rather than the request's
// effective org (which the transport has already checked). The credential is
// switched to that org first, exactly as for an org-scoped call, so an org
// that blocks AI agents can't be reached by naming it in a tool argument.
//
// Use it for a tool that gains access to the organization. A tool that only
// takes access away (removing an org from a group) has no need of the org's
// consent and must not require it.
func RequireAIAgentAccessToOrg(ctx context.Context, oid string) error {
	if err := auth.ValidateOID(oid); err != nil {
		return fmt.Errorf("invalid organization ID: %w", err)
	}
	// Without enforcement (or a cache to check against) there is no check to
	// run, and the switch below is not free: in UID OAuth mode it exchanges the
	// Firebase token for a JWT over the network, and a failure there would fail
	// a call that needs no permission.
	if !auth.IsPermissionEnforcementEnabled(ctx) || auth.GetPermissionCache(ctx) == nil {
		return nil
	}
	orgCtx, err := auth.WithOID(ctx, oid, nil)
	if err != nil {
		return fmt.Errorf("cannot act on organization %s with this credential: %w", oid, err)
	}
	return CheckAIAgentPermission(orgCtx, oid)
}

// Helper functions for creating tool results

// ToJSON converts a value to compact JSON string without HTML escaping
func ToJSON(v interface{}) string {
	var buf bytes.Buffer
	encoder := json.NewEncoder(&buf)
	encoder.SetEscapeHTML(false) // Prevent &, <, > from being escaped as \u0026, \u003c, \u003e

	if err := encoder.Encode(v); err != nil {
		return fmt.Sprintf("{\"error\": \"failed to marshal JSON: %v\"}", err)
	}

	// encoder.Encode() adds a trailing newline, trim it
	return strings.TrimSuffix(buf.String(), "\n")
}

// SuccessResult creates a successful tool result
func SuccessResult(data interface{}) *mcp.CallToolResult {
	return mcp.NewToolResultText(ToJSON(data))
}

// ErrorResult creates an error tool result
func ErrorResult(message string) *mcp.CallToolResult {
	return mcp.NewToolResultError(message)
}

// ErrorResultf creates an error tool result with formatting
func ErrorResultf(format string, args ...interface{}) *mcp.CallToolResult {
	return mcp.NewToolResultError(fmt.Sprintf(format, args...))
}

// ValidateToolParameters validates parameters against a tool's schema.
// It checks that all required parameters are present and that parameter types match.
// Returns nil if validation passes, or an error describing what's wrong.
func ValidateToolParameters(schema mcp.Tool, params map[string]interface{}) error {
	inputSchema := schema.InputSchema

	// Check required parameters
	for _, required := range inputSchema.Required {
		if _, ok := params[required]; !ok {
			return fmt.Errorf("missing required parameter: %s", required)
		}
	}

	// Validate parameter types
	for paramName, paramValue := range params {
		propDef, ok := inputSchema.Properties[paramName]
		if !ok {
			// Parameter not in schema - allow extra parameters for flexibility
			continue
		}

		// Extract type from property definition
		propMap, ok := propDef.(map[string]any)
		if !ok {
			continue // Can't validate if property definition is not a map
		}

		expectedType, ok := propMap["type"].(string)
		if !ok {
			continue // No type specified, skip validation
		}

		// Validate type
		if err := validateParameterType(paramName, paramValue, expectedType); err != nil {
			return err
		}
	}

	return nil
}

// GetUnknownParameters returns a list of parameter names that are not defined in the schema.
// Returns nil if all parameters are valid.
func GetUnknownParameters(schema mcp.Tool, params map[string]interface{}) []string {
	var unknown []string
	inputSchema := schema.InputSchema

	for paramName := range params {
		if _, ok := inputSchema.Properties[paramName]; !ok {
			unknown = append(unknown, paramName)
		}
	}

	return unknown
}

// validateParameterType checks if a parameter value matches the expected JSON Schema type
func validateParameterType(name string, value interface{}, expectedType string) error {
	if value == nil {
		return nil // nil is valid for any type (represents absence)
	}

	switch expectedType {
	case "string":
		if _, ok := value.(string); !ok {
			return fmt.Errorf("parameter %q must be a string, got %T", name, value)
		}
	case "number":
		switch value.(type) {
		case float64, float32, int, int64, int32:
			// Valid number types
		default:
			return fmt.Errorf("parameter %q must be a number, got %T", name, value)
		}
	case "integer":
		switch value.(type) {
		case int, int64, int32, float64: // JSON numbers come as float64
			// Valid integer types
		default:
			return fmt.Errorf("parameter %q must be an integer, got %T", name, value)
		}
	case "boolean":
		if _, ok := value.(bool); !ok {
			return fmt.Errorf("parameter %q must be a boolean, got %T", name, value)
		}
	case "object":
		if _, ok := value.(map[string]interface{}); !ok {
			return fmt.Errorf("parameter %q must be an object, got %T", name, value)
		}
	case "array":
		if _, ok := value.([]interface{}); !ok {
			return fmt.Errorf("parameter %q must be an array, got %T", name, value)
		}
	}

	return nil
}

// CallTool is the core function for calling a registered tool by name.
// It handles tool lookup, parameter validation, OID switching, and GCS wrapping.
// This function provides a unified code path for internal tool calls.
//
// Parameters:
//   - ctx: Context containing auth information
//   - toolName: Name of the registered tool to call
//   - args: Parameters to pass to the tool
//
// Returns the tool result or an error. Note that validation errors are returned
// as error results (IsError=true) rather than Go errors.
func CallTool(ctx context.Context, toolName string, args map[string]interface{}) (*mcp.CallToolResult, error) {
	// Look up the tool
	reg, ok := GetTool(toolName)
	if !ok {
		return ErrorResultf("tool %q not found", toolName), nil
	}

	// Every internal dispatch honors the caller's OAuth scope, so a meta tool
	// cannot reach a tool its token may not call (no-op for credentials that
	// are not OAuth-scoped).
	if err := CheckToolScope(ctx, reg); err != nil {
		return nil, err
	}

	// Validate parameters against schema
	if err := ValidateToolParameters(reg.ToolSchema(), args); err != nil {
		return ErrorResultf("parameter validation failed: %v", err), nil
	}

	// Handle OID switching if tool requires it
	if reg.NeedsOID() {
		// Resolve the OID the call will actually execute against: the explicit
		// argument when given, otherwise the OID already pinned on the auth
		// context (in any mode). The ai_agent.operate check keys off that
		// effective OID so that omitting the argument cannot bypass it.
		effectiveOID := ""
		if oidParam, ok := args["oid"].(string); ok && oidParam != "" {
			var err error
			ctx, err = auth.WithOID(ctx, oidParam, nil)
			if err != nil {
				return ErrorResultf("failed to switch OID: %v", err), nil
			}
			effectiveOID = oidParam
		} else if authCtx, err := auth.FromContext(ctx); err == nil {
			effectiveOID = authCtx.OID
		}

		// Under raw-JWT passthrough no org is pinned, so an org-scoped tool must
		// be given an explicit oid. The HTTP dispatcher refuses that case before
		// dispatch; apply the same rule here so reaching a tool indirectly
		// through lc_call_tool cannot dodge the guard (and with it the permission
		// check). Outside passthrough an empty OID is left alone: some
		// RequiresOID tools legitimately work without one (who_am_i resolves a
		// client, not an org), and refusing them here would break callers.
		if effectiveOID == "" && auth.IsJWTPassthrough(ctx) {
			return ErrorResultf("'oid' parameter is required for tool '%s' when using JWT authentication", toolName), nil
		}

		// Skip the check for tools marked with SkipsAIAgentPermission, and for
		// genuinely org-less contexts (the call fails downstream if it needs one).
		if effectiveOID != "" && !reg.SkipsAIAgentPermissionCheck() {
			if err := CheckAIAgentPermission(ctx, effectiveOID); err != nil {
				return ErrorResultf("%v", err), nil
			}
		}
	}

	// Call the handler
	result, err := reg.Invoke(ctx, args)
	if err != nil {
		return result, err
	}

	// Wrap large results with GCS
	wrappedResult := gcs.WrapMCPResult(ctx, result, toolName)
	if mcpResult, ok := wrappedResult.(*mcp.CallToolResult); ok {
		return mcpResult, nil
	}

	return result, nil
}
