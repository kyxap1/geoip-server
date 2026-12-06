package types

// GeoIPInfo represents comprehensive GeoIP information.
// Field names and order follow the freegeoip API this server replaces; asn, asn_org and isp are extras appended at the end.
type GeoIPInfo struct {
	IP          string  `json:"ip" xml:"IP" csv:"ip"`
	CountryCode string  `json:"country_code" xml:"CountryCode" csv:"country_code"`
	Country     string  `json:"country_name" xml:"CountryName" csv:"country_name"`
	RegionCode  string  `json:"region_code" xml:"RegionCode" csv:"region_code"`
	Region      string  `json:"region_name" xml:"RegionName" csv:"region_name"`
	City        string  `json:"city" xml:"City" csv:"city"`
	PostalCode  string  `json:"zip_code" xml:"ZipCode" csv:"zip_code"`
	TimeZone    string  `json:"time_zone" xml:"TimeZone" csv:"time_zone"`
	Latitude    float64 `json:"latitude" xml:"Latitude" csv:"latitude"`
	Longitude   float64 `json:"longitude" xml:"Longitude" csv:"longitude"`
	ASN         uint    `json:"asn" xml:"ASN" csv:"asn"`
	ASNOrg      string  `json:"asn_org" xml:"ASNOrg" csv:"asn_org"`
	ISP         string  `json:"isp" xml:"ISP" csv:"isp"`
}
