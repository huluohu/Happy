package native

import (
	"encoding/base64"
	"encoding/json"
)

// BaiduReviewBundleMax caps the exact offline review bundle the CLI accepts.
const BaiduReviewBundleMax = 16 << 10

const baiduReviewBundleFormat = "happy-native-baidu-review-bundle-v1"

type baiduReviewBundle struct{ Pins, Approval, Signature []byte }

type baiduReviewBundleWire struct {
	Format    string `json:"format"`
	Pins      string `json:"pins"`
	Approval  string `json:"approval"`
	Signature string `json:"signature"`
}

func encodeBaiduReviewBundle(b baiduReviewBundle) ([]byte, error) {
	return json.Marshal(baiduReviewBundleWire{baiduReviewBundleFormat, base64.StdEncoding.EncodeToString(b.Pins),
		base64.StdEncoding.EncodeToString(b.Approval), base64.StdEncoding.EncodeToString(b.Signature)})
}

type baiduSelectedRootPinsV1 struct {
	Format           string `json:"format"`
	Signer           string `json:"signer"`
	ManagerSHA       string `json:"managerSha256"`
	QualificationSHA string `json:"qualificationSha256"`
}
