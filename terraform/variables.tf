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
  description = "The audience for JWT"
  type        = list(string)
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

variable "lambda_sign_zip_path" {
  description = "Path to lambda_sign.zip. Defaults to dist/lambda_sign.zip next to the root module"
  type        = string
  default     = null
}

variable "lambda_public_key_zip_path" {
  description = "Path to lambda_public_key.zip. Defaults to dist/lambda_public_key.zip next to the root module"
  type        = string
  default     = null
}
