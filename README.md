# Simple GeoIP API
![](https://img.shields.io/github/stars/tristanbudd/simple-geoip-api.svg) ![](https://img.shields.io/github/forks/tristanbudd/simple-geoip-api.svg) ![](https://img.shields.io/github/issues/tristanbudd/simple-geoip-api.svg)

## What is this for?
Simple GeoIP API is an open source Node.js REST API that provides comprehensive IP address geolocation and analysis.

**Some of the key features of the API:**
- Geographic data including city, region, country, continent, postal code, coordinates, timezone, and location accuracy radius.
- ASN (Autonomous System Number) information with organization details and network.
- Privacy detection for VPNs, VPS, Tor exit nodes, hosting providers, and cloud providers.
- Automatic Tor exit node list updates every 60 seconds.
- Country information including currency, languages (BCP 47 format), phone codes, and EU membership status.
- Abuse contact information via WHOIS lookup (address, email, phone, organization).
- Reverse DNS hostname resolution.
- Custom X-API-Key header authentication.
- Optional request logging toggle (disabled by default).
- IPv4 address support with validation.

## Installation
1. Clone or download this repository.
2. Download GeoLite2-ASN and GeoLite2-City databases from: https://github.com/P3TERX/GeoLite.mmdb
3. Place the database files in the `db/` directory as `GeoLite2-ASN.mmdb` and `GeoLite2-City.mmdb`.
4. Create a `.env` file in the root directory with the following configuration:
```env
API_KEY=your_secret_api_key_here
SERVER_PORT=9000
TOR_UPDATE_INTERVAL=60
ENABLE_LOGGING=false
```
- `API_KEY` - **Required** - Your custom API authentication key
- `SERVER_PORT` - **Optional** - Server port (default: 9000)
- `TOR_UPDATE_INTERVAL` - **Optional** - Tor list update interval in seconds, minimum 10 (default: 60)
- `ENABLE_LOGGING` - **Optional** - Set to `true` to enable request logging (default: false)

5. Install all node dependencies: `npm install`
6. Start the API server: `npm start` or `npm run dev`
7. The API will be accessible at `http://localhost:9000` (or your configured port)

## Usage
Send a POST request to `/` with an X-API-Key header and JSON body containing the IP address:
```json
{
  "ip": "8.8.8.8"
}
```

## Response Fields
| Field | Type | Description |
|-------|------|-------------|
| `message` | string | Status message indicating success or error |
| `ip` | string | IP address that was queried |
| `hostname` | string/null | Reverse DNS hostname for the IP |
| `city` | string/null | City name in English |
| `region` | string/null | Region/State name in English |
| `country` | string/null | Country name in English |
| `country_code` | string/null | ISO 3166-1 alpha-2 country code (e.g., "US", "GB") |
| `continent` | string/null | Continent name in English |
| `continent_code` | string/null | Two-letter continent code (e.g., "NA", "EU", "AS") |
| `postal_code` | string/null | Postal/ZIP code |
| `loc` | string/null | Coordinates in "latitude,longitude" format |
| `accuracy_radius` | number/null | Location accuracy radius in kilometers |
| `timezone` | string/null | IANA timezone identifier (e.g., "America/New_York") |
| `currency` | string/null | ISO 4217 currency code (e.g., "USD", "EUR") |
| `languages` | array/null | Array of BCP 47 language codes (e.g., ["en-US"]) |
| `phone` | string/null | International dialing code (e.g., "+1", "+44") |
| `eu` | boolean/null | EU member state status (true/false) |
| `asn` | object/null | Autonomous System Number information |
| `asn.asn` | string | ASN identifier (e.g., "AS15169") |
| `asn.name` | string | ASN organization name |
| `asn.network` | string | Network CIDR range |
| `privacy` | object | Privacy detection flags |
| `privacy.vpn` | boolean | True if IP belongs to a known VPN provider (ASN-based) |
| `privacy.vps` | boolean | True if IP belongs to a VPS provider (e.g., DigitalOcean, Vultr, Linode) - detects virtual private servers |
| `privacy.tor` | boolean | True if IP is a Tor exit node |
| `privacy.hosting` | boolean | True if IP belongs to a hosting/datacenter company (broader than VPS, includes dedicated servers, colocation, cloud hosting) - keyword-based detection |
| `privacy.provider` | boolean | True if IP belongs to a cloud/infrastructure provider (ASN-based) |
| `abuse` | object/null | Abuse contact information from WHOIS |
| `abuse.address` | string/null | Physical address of the network operator |
| `abuse.country` | string/null | Country of the network operator |
| `abuse.email` | string/null | Abuse contact email address |
| `abuse.name` | string/null | Organization or network name |
| `abuse.network` | string/null | Network identifier |
| `abuse.phone` | string/null | Contact phone number |