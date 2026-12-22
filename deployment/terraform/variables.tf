variable "project_id" {
  description = "Target Google Cloud project ID for PulseOps Agent Runtime infrastructure."
  type        = string
}

variable "region" {
  description = "Google Cloud region for Vertex AI Agent Runtime, Artifact Registry, and storage."
  type        = string
  default     = "us-central1"
}

variable "environment" {
  description = "Deployment environment label (dev, staging, or prod)."
  type        = string
  default     = "dev"

  validation {
    condition     = contains(["dev", "staging", "prod"], var.environment)
    error_message = "environment must be one of: dev, staging, prod."
  }
}

variable "ticketing_secret_id" {
  description = "Secret Manager secret ID storing the synthetic ticketing webhook key."
  type        = string
  default     = "pulseops-ticketing-api-key"
}
