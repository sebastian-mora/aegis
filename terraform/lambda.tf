data "aws_caller_identity" "current" {}
data "aws_region" "current" {}

# Both functions run the same binary from var.lambda_zip_path; AEGIS_HANDLER picks the handler.
# Build it with `make build-lambda` (dist/lambda.zip) or download lambda.zip from a GitHub release.
locals {
  lambda_zip_hash = filebase64sha256(var.lambda_zip_path)
}

resource "aws_iam_role" "lambda_role" {
  name = "${var.stage_name}-lambda-ssh-cert-signing-role"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Action = "sts:AssumeRole"
        Effect = "Allow"
        Principal = {
          Service = "lambda.amazonaws.com"
        }
      }
    ]
  })
}

resource "aws_iam_role_policy" "lambda_signing_policy" {
  name = "${var.stage_name}-lambda-ssh-cert-signing-policy"
  role = aws_iam_role.lambda_role.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect   = "Allow"
        Action   = "dynamodb:PutItem"
        Resource = aws_dynamodb_table.audit_table.arn
      },
      {
        Effect   = "Allow"
        Action   = ["kms:GetPublicKey", "kms:Sign"]
        Resource = aws_kms_key.ssh_user_ca_key.arn
      }
    ]
  })
}

resource "aws_iam_role_policy_attachment" "lambda_basic_execution" {
  role       = aws_iam_role.lambda_role.name
  policy_arn = "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"
}

resource "aws_lambda_permission" "allow_apigw_to_invoke" {
  statement_id  = "AllowAPIGatewayInvoke"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.ssh_cert_signer.function_name
  principal     = "apigateway.amazonaws.com"
  source_arn    = "arn:aws:execute-api:${data.aws_region.current.name}:${data.aws_caller_identity.current.account_id}:${aws_apigatewayv2_api.api.id}/*/*/*"
}

resource "aws_lambda_permission" "allow_apigw_to_invoke_public_key" {
  statement_id  = "AllowAPIGatewayInvoke"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.get_public_key.function_name
  principal     = "apigateway.amazonaws.com"
  source_arn    = "arn:aws:execute-api:${data.aws_region.current.name}:${data.aws_caller_identity.current.account_id}:${aws_apigatewayv2_api.api.id}/*/*/*"
}

resource "aws_lambda_function" "ssh_cert_signer" {
  function_name    = "${var.stage_name}-aegis-ssh-cert-signer"
  role             = aws_iam_role.lambda_role.arn
  package_type     = "Zip"
  filename         = var.lambda_zip_path
  source_code_hash = local.lambda_zip_hash
  handler          = "bootstrap"
  runtime          = var.lambda_runtime
  architectures    = ["x86_64"]

  environment {
    variables = {
      AEGIS_HANDLER        = "sign"
      KMS_KEY_ID           = aws_kms_key.ssh_user_ca_key.key_id
      JSME_PATH_EXPRESSION = var.jsme_expression
      DYNAMO_DB_TABLE      = aws_dynamodb_table.audit_table.name
      # The Lambda verifies tokens itself too (defense in depth behind the API Gateway authorizer)
      JWT_ISSUER   = var.jwt_issuer
      JWT_AUDIENCE = var.jwt_audience
    }
  }
}

resource "aws_lambda_function" "get_public_key" {
  function_name    = "${var.stage_name}-aegis-ssh-cert-public-key"
  role             = aws_iam_role.lambda_public_key_role.arn
  package_type     = "Zip"
  filename         = var.lambda_zip_path
  source_code_hash = local.lambda_zip_hash
  handler          = "bootstrap"
  runtime          = var.lambda_runtime
  architectures    = ["x86_64"]

  environment {
    variables = {
      AEGIS_HANDLER = "public_key"
      KMS_KEY_ID    = aws_kms_key.ssh_user_ca_key.key_id
    }
  }
}

# Separate minimal IAM role for public key Lambda (only needs KMS GetPublicKey)
resource "aws_iam_role" "lambda_public_key_role" {
  name = "${var.stage_name}-lambda-ssh-public-key-role"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Action = "sts:AssumeRole"
        Effect = "Allow"
        Principal = {
          Service = "lambda.amazonaws.com"
        }
      }
    ]
  })
}

resource "aws_iam_role_policy" "lambda_public_key_kms_policy" {
  name = "${var.stage_name}-lambda-ssh-public-key-kms-policy"
  role = aws_iam_role.lambda_public_key_role.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect   = "Allow"
        Action   = "kms:GetPublicKey"
        Resource = aws_kms_key.ssh_user_ca_key.arn
      }
    ]
  })
}

resource "aws_iam_role_policy_attachment" "lambda_public_key_basic_execution" {
  role       = aws_iam_role.lambda_public_key_role.name
  policy_arn = "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"
}
