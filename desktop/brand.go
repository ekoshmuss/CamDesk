package main

import "strings"

// Префиксы MAC производителей камер из реестра IEEE OUI. Здесь только компании,
// чьи сетевые устройства являются камерами и регистраторами.
var cameraOUI = map[string]string{
	"Hikvision":     "040312 085411 08a189 08cc81 0c75d2 1012fb 1868cb 188025 240f9b 2428fd 2432ae 244845 24b105 2857be 2ca59c 340962 3c1bf8 40acbf 4419b6 4447cc 44a642 4c62df 4cbd8f 4cf5dc 50e538 548c81 54c415 5803fb 5850ed 5c345b 64db8b 686dbc 743fc2 807c62 80beaf 80f5ae 849a40 8ce748 94e1ac 988b0a 989de5 98df82 98f112 a0ff0c a41437 a4d5c2 acb92f accb51 b4a382 bc5e33 bc9b5e bcad28 bcbac2 c0517e c056e3 c06ded c42f90 d4e853 dc07f8 dcd26a e0baad e0ca3c e0df13 e8a0ed eca971 ecc89c f84dfc fc9ffd",
	"Dahua":         "08eded 14a78b 24526a 38af29 3ce36b 3cef8c 4c11bf 5cf51a 64fd29 6c1c71 74c929 8ce9b4 9002a9 98f9cc 9c1463 a0bd1d b44c3b bc325f c0395a c4aac4 d4430e e02efe e0508b e4246c f4b1c2 f8ce07 fc5f49 fcb69d",
	"EZVIZ":         "20bbbc 54d60d 588fcf 64f2fb 78a6a0 78c1ae ec97e0",
	"Tiandy":        "3cda6d e4e66c",
	"Axis":          "00408c accc8e b8a44f e82725",
	"GeoVision":     "0013e2",
	"Milesight":     "1cc316 24e124",
	"Raysharp":      "002363",
	"Jovision":      "ac9572 e06290",
	"Sunell":        "001c27",
	"Provision-ISR": "a0e025",
	"Amcrest":       "00651e 9c8ecd a06032",
	"Uniview":       "48ea63 6cf17e c47905",
	"Infinova":      "00188a",
	"Hanwha":        "e43022",
	"Reolink":       "ec71db",
	"Mobotix":       "0003c5",
	"Vivotek":       "0002d1",
}
var brandByOUI = func() map[string]string {
	out := map[string]string{}
	for brand, list := range cameraOUI {
		for _, p := range strings.Fields(list) {
			out[p] = brand
		}
	}
	return out
}()

// Слова, по которым бренд узнаётся в имени и модели из ответа камеры.
var brandWords = []struct{ word, brand string }{
	{"hiwatch", "HiWatch"}, {"hikvision", "Hikvision"}, {"ezviz", "EZVIZ"}, {"dahua", "Dahua"}, {"imou", "Imou"},
	{"uniview", "Uniview"}, {"unv", "Uniview"}, {"axis", "Axis"}, {"vivotek", "Vivotek"},
	{"hanwha", "Hanwha"}, {"wisenet", "Hanwha"}, {"mobotix", "Mobotix"}, {"tiandy", "Tiandy"}, {"milesight", "Milesight"},
	{"reolink", "Reolink"}, {"amcrest", "Amcrest"}, {"jovision", "Jovision"}, {"sunell", "Sunell"}, {"geovision", "GeoVision"},
	{"avigilon", "Avigilon"}, {"foscam", "Foscam"}, {"tvt", "TVT"}, {"trassir", "TRASSIR"}, {"beward", "Beward"},
	{"tp-link", "TP-Link"}, {"tapo", "TP-Link"}, {"bosch", "Bosch"}, {"xiongmai", "Xiongmai"}, {"cft", "CFT"},
}

// Сначала то, что камера сообщила о себе, затем характерные обозначения моделей, затем MAC.
func brandOf(name, hardware, mac string) string {
	words := strings.FieldsFunc(strings.ToLower(name+" "+hardware), func(r rune) bool { return strings.ContainsRune(" _,;/()", r) })
	for _, b := range brandWords {
		for _, w := range words {
			if strings.HasPrefix(w, b.word) {
				return b.brand
			}
		}
	}
	if b := brandByOUI[strings.ReplaceAll(cleanMAC(mac), ":", "")[:min(6, len(cleanMAC(mac)))]]; b != "" {
		return b
	}
	for _, w := range words {
		switch {
		case strings.HasPrefix(w, "ds-2"), strings.HasPrefix(w, "ds-7"):
			return "Hikvision"
		case strings.HasPrefix(w, "ipc-hd"), strings.HasPrefix(w, "ipc-hf"), strings.HasPrefix(w, "dh-"):
			return "Dahua"
		}
	}
	return ""
}
