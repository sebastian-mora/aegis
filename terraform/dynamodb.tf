resource "aws_dynamodb_table" "audit_table" {
  name         = "${var.stage_name}-aegis-audit"
  hash_key     = "CertificateKeyId"
  billing_mode = "PAY_PER_REQUEST"

  attribute {
    name = "CertificateKeyId"
    type = "S"
  }
}
