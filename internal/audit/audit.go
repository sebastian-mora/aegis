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

type DynamoClient interface {
	PutItem(ctx context.Context, input *dynamodb.PutItemInput, optFns ...func(*dynamodb.Options)) (*dynamodb.PutItemOutput, error)
	Query(ctx context.Context, input *dynamodb.QueryInput, optFns ...func(*dynamodb.Options)) (*dynamodb.QueryOutput, error)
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

func (store *DynamoAuditStore) Read(days int) ([]KeySignEvent, error) {
	// fetch all items within the specified number of days
	cutoff := time.Now().AddDate(0, 0, -days)
	res, err := store.Client.Query(context.TODO(), &dynamodb.QueryInput{
		TableName:              aws.String(store.TableName),
		KeyConditionExpression: aws.String("SignedAt >= :cutoff"),
		ExpressionAttributeValues: map[string]types.AttributeValue{
			":cutoff": &types.AttributeValueMemberS{Value: cutoff.Format(time.RFC3339)},
		},
	})

	if err != nil {
		return nil, err
	}

	results := make([]KeySignEvent, len(res.Items))

	for i, item := range res.Items {
		signedAt, _ := time.Parse(time.RFC3339, item["SignedAt"].(*types.AttributeValueMemberS).Value)
		expiresAt, _ := time.Parse(time.RFC3339, item["ExpiresAt"].(*types.AttributeValueMemberS).Value)

		results[i] = KeySignEvent{
			SignedAt:               signedAt,
			PublicKey:              item["PublicKey"].(*types.AttributeValueMemberS).Value,
			PublicKeyFingerprint:   item["PublicKeyFingerprint"].(*types.AttributeValueMemberS).Value,
			CertificateKeyId:       item["CertificateKeyId"].(*types.AttributeValueMemberS).Value,
			CAPublicKeyFingerprint: item["CAPublicKeyFingerprint"].(*types.AttributeValueMemberS).Value,
			SourceIp:               item["SourceIp"].(*types.AttributeValueMemberS).Value,
			Sub:                    item["Sub"].(*types.AttributeValueMemberS).Value,
			Aud:                    item["Aud"].(*types.AttributeValueMemberS).Value,
			Iss:                    item["Iss"].(*types.AttributeValueMemberS).Value,
			ExpiresAt:              expiresAt,
			UserAgent:              item["UserAgent"].(*types.AttributeValueMemberS).Value,
			Principals:             attributeValueMemberLToStringSlice(item["Principals"]),
		}
	}
	return results, nil
}
