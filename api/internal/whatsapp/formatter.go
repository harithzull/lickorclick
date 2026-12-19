package whatsapp

import (
	"fmt"
	"strings"

	"github.com/harithzull/lickorclick/api/internal/extract"
	"github.com/harithzull/lickorclick/api/internal/store"
)

// FormatScanReply produces a concise, WhatsApp-formatted verdict message in Bahasa Malaysia or English.
func FormatScanReply(scan *store.Scan, publicBaseURL, langHint string) string {
	reportURL := strings.TrimRight(publicBaseURL, "/") + "/report/" + scan.PublicID
	isMalay := langHint == "ms"

	verdictHeader := verdictBanner(scan.Verdict, isMalay)
	var b strings.Builder

	b.WriteString(verdictHeader)
	b.WriteString("\n")

	if scan.Verdict == "blocked_ssrf" {
		if isMalay {
			b.WriteString("Pautan ini menghala ke alamat rangkaian dalaman/peribadi dan disekat demi keselamatan.\n")
		} else {
			b.WriteString("This link targets an internal/private network address and was blocked for safety.\n")
		}
		b.WriteString(fmt.Sprintf("\nLaporan penuh: %s", reportURL))
		return b.String()
	}

	if isMalay {
		b.WriteString(fmt.Sprintf("*Skor Risiko:* %d/100\n", scan.RiskScore))
		if scan.FinalDomain != "" {
			b.WriteString(fmt.Sprintf("*Domain Akhir:* %s\n", scan.FinalDomain))
		}
		if scan.MatchedBrandName != "" && !scan.IsOfficialDomain {
			b.WriteString(fmt.Sprintf("*Amaran Penyamaran:* Menyerupai *%s* (BUKAN domain rasmi!)\n", scan.MatchedBrandName))
		} else if scan.IsOfficialDomain && scan.MatchedBrandName != "" {
			b.WriteString(fmt.Sprintf("*Domain Rasmi Disahkan:* %s\n", scan.MatchedBrandName))
		}
	} else {
		b.WriteString(fmt.Sprintf("*Risk Score:* %d/100\n", scan.RiskScore))
		if scan.FinalDomain != "" {
			b.WriteString(fmt.Sprintf("*Final Domain:* %s\n", scan.FinalDomain))
		}
		if scan.MatchedBrandName != "" && !scan.IsOfficialDomain {
			b.WriteString(fmt.Sprintf("*Impersonation Alert:* Mimics *%s* (NOT an official domain!)\n", scan.MatchedBrandName))
		} else if scan.IsOfficialDomain && scan.MatchedBrandName != "" {
			b.WriteString(fmt.Sprintf("*Verified Official Brand:* %s\n", scan.MatchedBrandName))
		}
	}

	// Top evidence findings (up to 3)
	var findings []string
	for _, ind := range scan.Indicators {
		if ind.Points > 0 {
			findings = append(findings, fmt.Sprintf("• %s (+%d)", ind.Title, ind.Points))
			if len(findings) >= 3 {
				break
			}
		}
	}
	if len(findings) > 0 {
		if isMalay {
			b.WriteString("\n*Bukti Dikesan:*\n")
		} else {
			b.WriteString("\n*Key Evidence:*\n")
		}
		b.WriteString(strings.Join(findings, "\n"))
		b.WriteString("\n")
	}

	// Actionable safety advice
	b.WriteString("\n")
	b.WriteString(safetyAdvice(scan.Verdict, isMalay))
	b.WriteString("\n\n")
	if isMalay {
		b.WriteString(fmt.Sprintf("Laporan & tangkapan skrin selamat:\n%s", reportURL))
	} else {
		b.WriteString(fmt.Sprintf("Full report & safe screenshot:\n%s", reportURL))
	}
	return b.String()
}

func FormatHelpReply(langHint string) string {
	if langHint == "ms" {
		return "*lickorClick Bot: Penyemak Pautan Scam*\n\nHantar atau forward mana-mana pautan atau mesej SMS/WhatsApp yang mencurigakan kepada saya. Saya akan menyemak pautan tersebut dengan selamat di dalam sandbox tanpa membahayakan telefon anda."
	}
	return "*lickorClick Bot: Scam & Phishing Link Checker*\n\nForward any suspicious link or SMS/WhatsApp message here. I will unwrap redirects, check Malaysian brand impersonation, inspect forms/APK downloads in an isolated sandbox, and reply with a verdict."
}

func FormatRateLimitReply(langHint string) string {
	if langHint == "ms" {
		return "Anda telah menghantar terlalu banyak permintaan dalam seminit. Sila tunggu sebentar sebelum menyemak pautan seterusnya."
	}
	return "You have sent too many scan requests in the past minute. Please wait a moment before sending another link."
}

func DetectQuickLang(text string) string {
	_, _, lang := extract.DetectLures(text)
	return lang
}

func verdictBanner(verdict string, isMalay bool) string {
	switch verdict {
	case "malicious":
		if isMalay {
			return "🚨 *BERBAHAYA (MALICIOUS)*"
		}
		return "🚨 *DANGEROUS: MALICIOUS*"
	case "high_risk":
		if isMalay {
			return "⛔ *RISIKO TINGGI (HIGH RISK)*"
		}
		return "⛔ *HIGH RISK: LIKELY PHISHING*"
	case "suspicious":
		if isMalay {
			return "⚠️ *MENCURIGAKAN (SUSPICIOUS)*"
		}
		return "⚠️ *SUSPICIOUS LINK*"
	case "low_risk":
		if isMalay {
			return "🟡 *RISIKO RENDAH (LOW RISK)*"
		}
		return "🟡 *LOW RISK: PROCEED WITH CAUTION*"
	case "blocked_ssrf":
		if isMalay {
			return "🛡️ *DISEKAT (ALAMAT DALAMAN)*"
		}
		return "🛡️ *BLOCKED: PRIVATE/INTERNAL TARGET*"
	default:
		if isMalay {
			return "✅ *SELAMAT (TIADA ANCAMAN DIKESAN)*"
		}
		return "✅ *SAFE: NO THREATS DETECTED*"
	}
}

func safetyAdvice(verdict string, isMalay bool) string {
	switch verdict {
	case "malicious", "high_risk":
		if isMalay {
			return "*Nasihat:* JANGAN klik pautan ini, JANGAN muat turun fail .APK, dan JANGAN masukkan kata laluan, MyKad atau nombor TAC anda."
		}
		return "*Advice:* DO NOT open this link, install any .APK file, or enter your banking password, MyKad, or TAC/OTP."
	case "suspicious":
		if isMalay {
			return "*Nasihat:* Berhati-hati. Sahkan terus melalui aplikasi rasmi bank/agensi sebelum berkongsi maklumat peribadi."
		}
		return "*Advice:* Treat with caution. Verify directly through the official bank or agency app before entering any details."
	default:
		if isMalay {
			return "*Nasihat:* Tiada petunjuk phishing kritikal ditemui, tetapi sentiasa semak alamat URL sebelum log masuk."
		}
		return "*Advice:* No critical phishing indicators detected, though always verify the domain before signing in."
	}
}
