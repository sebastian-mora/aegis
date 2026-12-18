package audit

import (
	"context"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/dynamodb"
	"github.com/aws/aws-sdk-go-v2/service/dynamodb/types"
)

// signedAtFormat is RFC3339 with fixed-width nanoseconds
// This ensures that timestamps with the same second but different nanoseconds are correctly ordered.
const signedAtFormat = "2006-01-02T15:04:05.000000000Z07:00"

type AuditWriter interface {
	Write(event KeySignEvent) error
}

type AuditReader interface {
	Read(days int) ([]KeySignEvent, error)
}

type AuditReaderWriter interface {
	AuditReader
	AuditWriter
}

type DynamoClient interface {
	PutItem(ctx context.Context, input *dynamodb.PutItemInput, optFns ...func(*dynamodb.Options)) (*dynamodb.PutItemOutput, error)
	Scan(ctx context.Context, input *dynamodb.ScanInput, optFns ...func(*dynamodb.Options)) (*dynamodb.ScanOutput, error)
}

type DynamoAuditStore struct {
	Client    DynamoClient
	TableName string
}

func NewDynamoDbAuditStore(tableName string) (*DynamoAuditStore, error) {
	cfg, err := config.LoadDefaultConfig(context.TODO())
	if err != nil {
		return nil, err
	}

	dbClient := dynamodb.NewFromConfig(cfg)

	return &DynamoAuditStore{
		Client:    dbClient,
		TableName: tableName,
	}, nil
}

func (store *DynamoAuditStore) Write(event KeySignEvent) error {

	item := map[string]types.AttributeValue{
		"SignedAt":               &types.AttributeValueMemberS{Value: event.SignedAt.UTC().Format(signedAtFormat)},
		"PublicKey":              &types.AttributeValueMemberS{Value: event.PublicKey},
		"PublicKeyFingerprint":   &types.AttributeValueMemberS{Value: event.PublicKeyFingerprint},
		"CertificateKeyId":       &types.AttributeValueMemberS{Value: event.CertificateKeyId},
		"CAPublicKeyFingerprint": &types.AttributeValueMemberS{Value: event.CAPublicKeyFingerprint},
		"SourceIp":               &types.AttributeValueMemberS{Value: event.SourceIp},
		"Sub":                    &types.AttributeValueMemberS{Value: event.Sub},
		"Aud":                    &types.AttributeValueMemberS{Value: event.Aud},
		"Iss":                    &types.AttributeValueMemberS{Value: event.Iss},
		"ExpiresAt":              &types.AttributeValueMemberS{Value: event.ExpiresAt.Format(time.RFC3339)},
		"UserAgent":              &types.AttributeValueMemberS{Value: event.UserAgent},
	}

	if len(event.Principals) > 0 {
		principals := make([]types.AttributeValue, len(event.Principals))
		for i, p := range event.Principals {
			principals[i] = &types.AttributeValueMemberS{Value: p}
		}
		item["Principals"] = &types.AttributeValueMemberL{Value: principals}
	}

	_, err := store.Client.PutItem(context.TODO(), &dynamodb.PutItemInput{
		TableName: aws.String(store.TableName),
		Item:      item,
		// CertificateKeyId is the table's key. Fail rather than overwrite an existing event if it is ever reused
		ConditionExpression: aws.String("attribute_not_exists(CertificateKeyId)"),
	})
	return err
}

// Read returns every user's events from the last given number of days, in no particular order.
// The table is keyed by Sub, so reading across users needs a scan of the whole table.
func (store *DynamoAuditStore) Read(days int) ([]KeySignEvent, error) {
	// SignedAt is stored as a UTC RFC3339 string, so the cutoff must be UTC for them to compare correctly
	cutoff := time.Now().UTC().AddDate(0, 0, -days)
	paginator := dynamodb.NewScanPaginator(store.Client, &dynamodb.ScanInput{
		TableName:        aws.String(store.TableName),
		FilterExpression: aws.String("SignedAt >= :cutoff"),
		ExpressionAttributeValues: map[string]types.AttributeValue{
			":cutoff": &types.AttributeValueMemberS{Value: cutoff.Format(time.RFC3339)},
		},
	})

	results := []KeySignEvent{}
	for paginator.HasMorePages() {
		page, err := paginator.NextPage(context.TODO())
		if err != nil {
			return nil, err
		}
		for _, item := range page.Items {
			results = append(results, dynamoRecordToKeySignEvent(item))
		}
	}

	return results, nil
}
