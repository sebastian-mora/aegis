variable "stage_name" {
  description = "The name of the deployment stage"
  type        = string
  default     = "prod"
}

variable "jwt_audience" {
  description = "The audience for JWT: your OIDC client ID"
  type        = string
}

variable "jwt_issuer" {
  description = "The issuer of the JWT"
  type        = string
}

variable "jsme_expression" {
  type        = string
  description = "JSME Path expression that maps OAUTH attributes to SSH Cert Principals"
}

variable "lambda_runtime" {
  description = "Lambda runtime"
  type        = string
  default     = "provided.al2023"
}

variable "lambda_zip_path" {
  description = "Path to the Lambda zip, built with `make build-lambda` (dist/lambda.zip) or downloaded from a GitHub release"
  type        = string

  validation {
    condition     = fileexists(var.lambda_zip_path)
    error_message = "lambda_zip_path does not point to an existing file. Run `make build-lambda` or download lambda.zip from a release."
  }
}

variable "reserved_concurrency" {
  description = "Most copies of the function that can run at once; requests beyond it get HTTP 429"
  type        = number
  default     = 10
  nullable    = true

  validation {
    condition     = var.reserved_concurrency == null || try(var.reserved_concurrency >= 1, false)
    error_message = "reserved_concurrency must be at least 1 (0 would disable the function), or null for no cap."
  }
}
