package audit

import (
	"time"

	"github.com/aws/aws-sdk-go-v2/service/dynamodb/types"
)

// dynamoRecordToKeySignEvent converts a stored item to an event. Attributes that are missing, such
// as Principals when there were none, are left at their zero value.
func dynamoRecordToKeySignEvent(item map[string]types.AttributeValue) KeySignEvent {
	signedAt, _ := time.Parse(time.RFC3339, stringValue(item["SignedAt"]))
	expiresAt, _ := time.Parse(time.RFC3339, stringValue(item["ExpiresAt"]))

	return KeySignEvent{
		SignedAt:               signedAt,
		PublicKey:              stringValue(item["PublicKey"]),
		PublicKeyFingerprint:   stringValue(item["PublicKeyFingerprint"]),
		CertificateKeyId:       stringValue(item["CertificateKeyId"]),
		CAPublicKeyFingerprint: stringValue(item["CAPublicKeyFingerprint"]),
		SourceIp:               stringValue(item["SourceIp"]),
		Sub:                    stringValue(item["Sub"]),
		Aud:                    stringValue(item["Aud"]),
		Iss:                    stringValue(item["Iss"]),
		ExpiresAt:              expiresAt,
		UserAgent:              stringValue(item["UserAgent"]),
		Principals:             stringSliceValue(item["Principals"]),
	}
}

func stringValue(attr types.AttributeValue) string {
	if s, ok := attr.(*types.AttributeValueMemberS); ok {
		return s.Value
	}
	return ""
}

func stringSliceValue(attr types.AttributeValue) []string {
	l, ok := attr.(*types.AttributeValueMemberL)
	if !ok {
		return nil
	}
	result := make([]string, len(l.Value))
	for i, v := range l.Value {
		result[i] = stringValue(v)
	}
	return result
}
