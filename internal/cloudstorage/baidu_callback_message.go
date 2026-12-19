package cloudstorage

import (
	"net/http"
	"strings"

	"golang.org/x/text/language"
)

type baiduCallbackOutcome uint8

const (
	baiduCallbackReceived baiduCallbackOutcome = iota
	baiduCallbackDeclined
	baiduCallbackInvalid
	baiduCallbackInactive
)

var baiduCallbackMessages = map[string][4]string{
	"zh-Hans": {
		"已收到授权回调，尚未连接百度网盘。请回到原来的大喜标签页，核对并确认授权。",
		"未授予权限，百度网盘没有连接。若要重试，请回到原来的大喜标签页重新发起授权。",
		"这个授权回调无效。请回到原来的大喜标签页查看授权状态。",
		"这次授权已不再有效。请回到原来的大喜标签页重新发起授权。",
	},
	"zh-Hant": {
		"已收到授權回呼，尚未連線至百度網盤。請回到原本的大喜分頁，核對並確認授權。",
		"未授予權限，百度網盤未連線。若要重試，請回到原本的大喜分頁重新發起授權。",
		"這個授權回呼無效。請回到原本的大喜分頁查看授權狀態。",
		"這次授權已失效。請回到原本的大喜分頁重新發起授權。",
	},
	"lzh-Hant": {
		"授權之回報已至，百度網盤尚未接通。請返大喜原頁，覆核而確認之。",
		"權未授，百度網盤未接通。欲更試，請返大喜原頁，再行請授。",
		"此授權回報無效。請返大喜原頁，察其情狀。",
		"此授權已失其效。請返大喜原頁，再行請授。",
	},
	"en": {
		"Authorization was received. Baidu Netdisk is not connected yet. Return to the original Happy tab to review and confirm.",
		"Authorization was not granted. Baidu Netdisk is not connected. To start again, return to the original Happy tab.",
		"Invalid callback. Return to the original Happy tab to check the authorization status.",
		"Authorization is not active. Return to the original Happy tab to start again.",
	},
	"fr": {
		"Le retour d’autorisation a été reçu. Baidu Netdisk n’est pas encore connecté. Revenez à l’onglet Happy d’origine pour vérifier et confirmer.",
		"L’autorisation n’a pas été accordée. Baidu Netdisk n’est pas connecté. Pour recommencer, revenez à l’onglet Happy d’origine.",
		"Le retour d’autorisation est invalide. Revenez à l’onglet Happy d’origine pour vérifier l’état de l’autorisation.",
		"L’autorisation n’est plus active. Revenez à l’onglet Happy d’origine pour recommencer.",
	},
	"eo": {
		"La rajtiga respondo alvenis. Baidu Netdisk estas ankoraŭ ne konektita. Reiru al la origina Happy-langeto por kontroli kaj konfirmi.",
		"La rajtigo ne estis donita. Baidu Netdisk ne estas konektita. Por rekomenci, reiru al la origina Happy-langeto.",
		"La rajtiga respondo estas nevalida. Reiru al la origina Happy-langeto por kontroli la staton.",
		"La rajtigo ne plu estas aktiva. Reiru al la origina Happy-langeto por rekomenci.",
	},
}

func baiduCallbackLanguage(r *http.Request) string {
	fields, size := r.Header.Values("Accept-Language"), 0
	for _, field := range fields {
		size += len(field) + 1
		if size > 1024 {
			return "en"
		}
	}
	tags, _, err := language.ParseAcceptLanguage(strings.Join(fields, ","))
	if err != nil {
		return "en"
	}
	for _, tag := range tags {
		base, _ := tag.Base()
		switch base.String() {
		case "en", "fr", "eo":
			return base.String()
		case "lzh":
			return "lzh-Hant"
		case "zh":
			if script, _ := tag.Script(); script.String() == "Hant" {
				return "zh-Hant"
			}
			return "zh-Hans"
		}
	}
	return "en"
}

// The browser language selects only a fixed presentation string. It is
// never forwarded to Baidu, added to a redirect, or used for authorization.
func writeBaiduCallbackMessage(w http.ResponseWriter, r *http.Request, status int, outcome baiduCallbackOutcome) {
	locale := baiduCallbackLanguage(r)
	w.Header().Set("Content-Language", locale)
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(status)
	_, _ = w.Write([]byte(baiduCallbackMessages[locale][outcome]))
}
