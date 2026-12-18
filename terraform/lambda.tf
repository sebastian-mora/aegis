# A single function serves the whole API through its function URL; it verifies tokens itself.
# Build the zip with `make build-lambda` (dist/lambda.zip) or download lambda.zip from a GitHub release.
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
        Action   = ["dynamodb:PutItem", "dynamodb:Scan"]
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

resource "aws_lambda_function" "ssh_cert_signer" {
  function_name    = "${var.stage_name}-aegis-ssh-cert-signer"
  role             = aws_iam_role.lambda_role.arn
  package_type     = "Zip"
  filename         = var.lambda_zip_path
  source_code_hash = local.lambda_zip_hash
  handler          = "bootstrap"
  runtime          = var.lambda_runtime
  architectures    = ["x86_64"]

  # The function URL is public, so this is the cost guardrail
  reserved_concurrent_executions = var.reserved_concurrency

  environment {
    variables = {
      KMS_KEY_ID           = aws_kms_key.ssh_user_ca_key.key_id
      JSME_PATH_EXPRESSION = var.jsme_expression
      DYNAMO_DB_TABLE      = aws_dynamodb_table.audit_table.name
      JWT_ISSUER           = var.jwt_issuer
      JWT_AUDIENCE         = var.jwt_audience
    }
  }
}

# RESPONSE_STREAM is required by the aws-lambda-go lambdaurl adapter the function uses.
resource "aws_lambda_function_url" "aegis" {
  function_name      = aws_lambda_function.ssh_cert_signer.function_name
  authorization_type = "NONE"
  invoke_mode        = "RESPONSE_STREAM"
}


resource "aws_lambda_permission" "function_url" {
  statement_id           = "AllowPublicFunctionUrl"
  action                 = "lambda:InvokeFunctionUrl"
  function_name          = aws_lambda_function.ssh_cert_signer.function_name
  principal              = "*"
  function_url_auth_type = "NONE"
}

resource "aws_lambda_permission" "function_url_invoke" {
  statement_id             = "AllowPublicFunctionUrlInvoke"
  action                   = "lambda:InvokeFunction"
  function_name            = aws_lambda_function.ssh_cert_signer.function_name
  principal                = "*"
  invoked_via_function_url = true
}
