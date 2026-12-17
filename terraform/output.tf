output "api_endpoint" {
  description = "Base URL of the API (the Lambda function URL); use it as the client's AEGIS_ENDPOINT"
  value       = trimsuffix(aws_lambda_function_url.aegis.function_url, "/")
}

output "public_key_url" {
  description = "Unauthenticated URL serving the SSH user CA public key"
  value       = "${trimsuffix(aws_lambda_function_url.aegis.function_url, "/")}/aegis.pub"
}

output "kms_key_arn" {
  description = "ARN of the KMS key acting as the SSH user CA"
  value       = aws_kms_key.ssh_user_ca_key.arn
}

output "audit_table_name" {
  description = "DynamoDB table recording every signed certificate"
  value       = aws_dynamodb_table.audit_table.name
}
