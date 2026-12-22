output "runtime_service_account_email" {
  description = "Least-privilege runtime service account for PulseOps Agent Runtime."
  value       = google_service_account.pulseops_runtime_sa.email
}

output "staging_bucket_uri" {
  description = "GCS staging bucket URI for Vertex AI Agent Runtime deployment."
  value       = "gs://${google_storage_bucket.agent_staging.name}"
}

output "ticketing_secret_resource_name" {
  description = "Secret Manager resource name for the synthetic ticketing credential."
  value       = google_secret_manager_secret.ticketing_api_key.name
}

output "bigquery_analytics_dataset_id" {
  description = "BigQuery dataset ID for PulseOps Agent Analytics."
  value       = google_bigquery_dataset.agent_analytics.dataset_id
}
