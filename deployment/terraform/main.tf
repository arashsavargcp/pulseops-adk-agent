locals {
  required_apis = toset([
    "aiplatform.googleapis.com",
    "artifactregistry.googleapis.com",
    "cloudtrace.googleapis.com",
    "dlp.googleapis.com",
    "logging.googleapis.com",
    "secretmanager.googleapis.com",
    "storage.googleapis.com",
    "bigquery.googleapis.com",
  ])

  runtime_sa_roles = toset([
    "roles/aiplatform.user",
    "roles/cloudtrace.agent",
    "roles/logging.logWriter",
    "roles/dlp.user",
    "roles/bigquery.dataEditor",
  ])
}

resource "google_project_service" "enabled_apis" {
  for_each           = local.required_apis
  project            = var.project_id
  service            = each.value
  disable_on_destroy = false
}

# Dedicated least-privilege runtime service account for PulseOps ADK Agent
resource "google_service_account" "pulseops_runtime_sa" {
  account_id   = "pulseops-runtime-${var.environment}"
  display_name = "PulseOps ADK Agent Runtime (${var.environment})"
  description  = "Least-privilege runtime identity for PulseOps Vertex AI Agent Runtime."
  depends_on   = [google_project_service.enabled_apis]
}

resource "google_project_iam_member" "runtime_sa_bindings" {
  for_each = local.runtime_sa_roles
  project  = var.project_id
  role     = each.value
  member   = "serviceAccount:${google_service_account.pulseops_runtime_sa.email}"
}

# Staging bucket for Vertex AI Agent Runtime packages and evaluation artifacts
resource "google_storage_bucket" "agent_staging" {
  name                        = "${var.project_id}-pulseops-staging-${var.environment}"
  location                    = var.region
  uniform_bucket_level_access = true
  public_access_prevention    = "enforced"
  force_destroy               = var.environment != "prod"

  versioning {
    enabled = true
  }

  depends_on = [google_project_service.enabled_apis]
}

resource "google_storage_bucket_iam_member" "staging_bucket_access" {
  bucket = google_storage_bucket.agent_staging.name
  role   = "roles/storage.objectAdmin"
  member = "serviceAccount:${google_service_account.pulseops_runtime_sa.email}"
}

# Artifact Registry repository for packaged ADK agent artifacts / containers
resource "google_artifact_registry_repository" "pulseops_repo" {
  location      = var.region
  repository_id = "pulseops-agents-${var.environment}"
  description   = "Artifact Registry for PulseOps ADK Agent releases."
  format        = "DOCKER"
  depends_on    = [google_project_service.enabled_apis]
}

# Secret Manager container (populate secret version out-of-band; never hardcode in TF)
resource "google_secret_manager_secret" "ticketing_api_key" {
  secret_id = var.ticketing_secret_id

  replication {
    auto {}
  }

  depends_on = [google_project_service.enabled_apis]
}

resource "google_secret_manager_secret_iam_member" "ticketing_secret_accessor" {
  secret_id = google_secret_manager_secret.ticketing_api_key.secret_id
  role      = "roles/secretmanager.secretAccessor"
  member    = "serviceAccount:${google_service_account.pulseops_runtime_sa.email}"
}

# BigQuery dataset for structured Agent Analytics & evaluation history
resource "google_bigquery_dataset" "agent_analytics" {
  dataset_id                  = "pulseops_agent_analytics_${var.environment}"
  friendly_name               = "PulseOps Agent Analytics (${var.environment})"
  description                 = "Structured telemetry and evaluation metrics for PulseOps ADK Agent."
  location                    = var.region
  delete_contents_on_destroy  = var.environment != "prod"
  depends_on                  = [google_project_service.enabled_apis]
}
