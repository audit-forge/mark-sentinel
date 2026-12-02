# Arckon Compliance Starter Kit

These templates support planning and evidence collection, not compliance,
certification or operational assurance. See [HIPAA module limitations](HIPAA_MODULE_LIMITATIONS.md).

1. Copy this whole `compliance_starter_kit` folder into the directory Arckon scans
   on that device (your **home directory** by default), and rename it to **`compliance`**.
       cp -r compliance_starter_kit ~/compliance
2. Open each file and replace every **[PLACEHOLDER]** with your real values.
3. For `ai_runtime_config.json`: only set a flag to `true` / a real number if your
   system ACTUALLY has that control. If it doesn't, implement the control first.
4. Re-run the scan to review signals, then validate effective controls and
   applicable requirements independently. Template adoption does not establish
   compliance. AI-HIPAA-001 through AI-HIPAA-014 report unverified evidence as
   WARN, never PASS based on files, keywords, BAA strings or placeholders.

Standard filenames Arckon recognises (keep these names):
  ai_usage_policy.md  data_retention_policy.md  ai_incident_response_plan.md
  ai_asset_inventory.md  ai_runtime_config.json
