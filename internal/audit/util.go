package audit

import (
	"time"

	"github.com/aws/aws-sdk-go-v2/service/dynamodb/types"
)

func dynamoRecordToKeySignEvent(item map[string]types.AttributeValue) KeySignEvent {
	signedAt, _ := time.Parse(time.RFC3339, item["SignedAt"].(*types.AttributeValueMemberS).Value)
	expiresAt, _ := time.Parse(time.RFC3339, item["ExpiresAt"].(*types.AttributeValueMemberS).Value)

	return KeySignEvent{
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

func attributeValueMemberLToStringSlice(attr types.AttributeValue) []string {
	l := attr.(*types.AttributeValueMemberL).Value
	result := make([]string, len(l))
	for i, v := range l {
		result[i] = v.(*types.AttributeValueMemberS).Value
	}
	return result
}
