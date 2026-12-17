variable "api_name" {
  description = "The name of the API"
  type        = string
  default     = "aegis"
}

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

variable "release_version" {
  description = "Aegis release tag whose Lambda zip is deployed, e.g. v0.1.0. Use the same tag as the module source ?ref="
  type        = string
}
