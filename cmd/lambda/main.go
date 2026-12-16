package main

import (
	"context"
	"log/slog"
	"os"

	"github.com/aws/aws-lambda-go/lambda"
)

// One binary backs both Lambda functions; AEGIS_HANDLER picks which handler this function runs.
// They stay separate functions so the unauthenticated public key endpoint keeps a role that can
// only read the CA public key, never sign.
const envHandler = "AEGIS_HANDLER"

func main() {
	switch h := os.Getenv(envHandler); h {
	case "sign":
		// Initialize all dependencies
		handler, err := initialize(context.Background())
		if err != nil {
			slog.Error("initialization failed", "error", err)
			os.Exit(1)
		}

		slog.Info("Lambda handler initialized successfully")
		lambda.Start(handler.Handle)

	case "public_key":
		lambda.Start(handlePublicKey)

	default:
		slog.Error("unknown handler", "var", envHandler, "value", h)
		os.Exit(1)
	}
}
