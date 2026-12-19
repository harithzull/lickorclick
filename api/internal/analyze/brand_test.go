package analyze

import (
	"testing"

	"golang.org/x/net/idna"
)

func TestAnalyzeBrandMalaysianWatchlist(t *testing.T) {
	brands := DefaultBrands()
	cyrillicMaybank, err := idna.ToASCII("m\u0430ybank2u.com")
	if err != nil {
		t.Fatalf("idna.ToASCII failed: %v", err)
	}

	cases := []struct {
		name         string
		url          string
		wantBrand    string
		wantOfficial bool
		wantType     string
	}{
		{
			name:         "official maybank2u",
			url:          "https://www.maybank2u.com.my/home/m2u/common/login.do",
			wantBrand:    "Maybank2u",
			wantOfficial: true,
			wantType:     "official",
		},
		{
			name:         "official hasil gov my",
			url:          "https://bantuantunai.hasil.gov.my/",
			wantBrand:    "LHDN (HASiL)",
			wantOfficial: true,
			wantType:     "official",
		},
		{
			name:         "typosquat maybank2u leetspeak",
			url:          "https://mayb4nk2u.xyz/login",
			wantBrand:    "Maybank2u",
			wantOfficial: false,
			wantType:     "typosquat",
		},
		{
			name:         "typosquat edit distance 1 cimbclicks",
			url:          "https://cimbcliks.com/verify",
			wantBrand:    "CIMB Clicks",
			wantOfficial: false,
			wantType:     "typosquat",
		},
		{
			name:         "brand keyword in unofficial domain poslaju",
			url:          "https://poslaju-parcel-fee.top/pay",
			wantBrand:    "PosLaju",
			wantOfficial: false,
			wantType:     "typosquat",
		},
		{
			name:         "brand in subdomain of unrelated domain",
			url:          "https://shopee.verify-claim.xyz/reward",
			wantBrand:    "Shopee",
			wantOfficial: false,
			wantType:     "subdomain_or_path",
		},
		{
			name:         "IDN punycode homoglyph targeting maybank2u",
			url:          "https://" + cyrillicMaybank + "/login",
			wantBrand:    "Maybank2u",
			wantOfficial: false,
			wantType:     "homoglyph",
		},
		{
			name:         "short brand token tng in host",
			url:          "https://claim-tng-bonus.vip/redeem",
			wantBrand:    "Touch 'n Go",
			wantOfficial: false,
			wantType:     "alias",
		},
		{
			name:         "unrelated benign site",
			url:          "https://golang.org/doc/",
			wantBrand:    "",
			wantOfficial: false,
			wantType:     "",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res := AnalyzeBrand(tc.url, brands)
			gotBrand := ""
			if res.MatchedBrand != nil {
				gotBrand = res.MatchedBrand.Name
			}
			if gotBrand != tc.wantBrand {
				t.Fatalf("brand mismatch: got %q, want %q", gotBrand, tc.wantBrand)
			}
			if res.IsOfficialDomain != tc.wantOfficial {
				t.Fatalf("official mismatch: got %v, want %v", res.IsOfficialDomain, tc.wantOfficial)
			}
			if res.MatchType != tc.wantType {
				t.Fatalf("matchType mismatch: got %q, want %q", res.MatchType, tc.wantType)
			}
		})
	}
}
