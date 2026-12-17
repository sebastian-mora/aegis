package main

import (
	"context"
	"log/slog"
	"net/http"
	"os"

	"github.com/aws/aws-lambda-go/lambdacontext"
	"github.com/aws/aws-lambda-go/lambdaurl"
	"github.com/sebastian-mora/aegis/internal/logger"
)

// envListenAddr sets the address for the local server used outside Lambda.
const envListenAddr = "AEGIS_LISTEN_ADDR"

func main() {
	h, err := initialize(context.Background())
	if err != nil {
		slog.Error("initialization failed", "error", err)
		os.Exit(1)
	}

	// The Lambda runtime sets AWS_LAMBDA_RUNTIME_API; without it, serve the same routes locally.
	if _, ok := os.LookupEnv("AWS_LAMBDA_RUNTIME_API"); ok {
		// lambdaurl requires the function URL to use InvokeMode RESPONSE_STREAM.
		lambdaurl.Start(withLambdaContext(h))
		return
	}

	addr := os.Getenv(envListenAddr)
	if addr == "" {
		addr = "localhost:8080"
	}
	slog.Info("serving locally", "addr", addr)
	if err := http.ListenAndServe(addr, h); err != nil {
		slog.Error("server stopped", "error", err)
		os.Exit(1)
	}
}

// withLambdaContext adds the Lambda and function URL request IDs to the context for logging.
func withLambdaContext(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx := r.Context()
		if lc, ok := lambdacontext.FromContext(ctx); ok {
			ctx = context.WithValue(ctx, logger.AWSRequestIDKey, lc.AwsRequestID)
			ctx = context.WithValue(ctx, logger.FunctionARNKey, lc.InvokedFunctionArn)
		}
		if event, ok := lambdaurl.RequestFromContext(ctx); ok {
			ctx = context.WithValue(ctx, logger.RequestIDKey, event.RequestContext.RequestID)
		}
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}
