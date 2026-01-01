require('dotenv').config()
const express = require('express')
const dns = require('dns').promises
const maxmind = require('maxmind')
const axios = require('axios')
const fs = require('fs')
const path = require('path')
const whois = require('whois-json')

const SERVER_PORT = process.env.SERVER_PORT || 9000
const API_KEY = process.env.API_KEY
const TOR_UPDATE_INTERVAL = parseInt(process.env.TOR_UPDATE_INTERVAL) || 60
const ENABLE_LOGGING = process.env.ENABLE_LOGGING === 'true'

if (!API_KEY) {
    console.error('Error | API_KEY is not defined in .env file')
    process.exit(1)
}

if (!SERVER_PORT || isNaN(SERVER_PORT)) {
    console.error('Error | SERVER_PORT is invalid or not defined')
    process.exit(1)
}

if (isNaN(TOR_UPDATE_INTERVAL) || TOR_UPDATE_INTERVAL < 10) {
    console.error('Error | TOR_UPDATE_INTERVAL must be at least 10 seconds')
    process.exit(1)
}

const ipv4Regex = /^(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}$/
const asnDbPath = path.join(__dirname, 'db/GeoLite2-ASN.mmdb')
const cityDbPath = path.join(__dirname, 'db/GeoLite2-City.mmdb')

if (!fs.existsSync(asnDbPath)) {
    console.error('Error | GeoLite2-ASN.mmdb not found in db/ directory')
    process.exit(1)
}

if (!fs.existsSync(cityDbPath)) {
    console.error('Error | GeoLite2-City.mmdb not found in db/ directory')
    process.exit(1)
}

const vpnAsns = JSON.parse(fs.readFileSync(path.join(__dirname, 'data/vpn_asns.json'), 'utf8'))
const vpsAsns = JSON.parse(fs.readFileSync(path.join(__dirname, 'data/vps_asns.json'), 'utf8'))
const providerAsns = JSON.parse(fs.readFileSync(path.join(__dirname, 'data/provider_asns.json'), 'utf8'))
const hostingCompanies = JSON.parse(fs.readFileSync(path.join(__dirname, 'data/hosting_companies.json'), 'utf8'))
const countryData = JSON.parse(fs.readFileSync(path.join(__dirname, 'data/country_data.json'), 'utf8'))

let asnReader
let cityReader
let torExitNodes = []

function getTimestamp() {
    return new Date().toISOString()
}

function inferHosting(asnOrg) {
    if (!asnOrg) return false
    const org = asnOrg.toLowerCase()
    return hostingCompanies.some(k => org.includes(k.toLowerCase()))
}

async function updateTorList() {
    try {
        const res = await axios.get('https://check.torproject.org/exit-addresses', { timeout: 10000 })
        torExitNodes = res.data
            .split('\n')
            .filter(line => line.startsWith('ExitAddress'))
            .map(line => line.split(' ')[1])
        if (ENABLE_LOGGING) console.log(`Info | ${getTimestamp()} | Tor list updated: ${torExitNodes.length} nodes`)
    } catch (err) {
        console.error(`Error | ${getTimestamp()} | Failed to update Tor list:`, err.message)
    }
}

function isTor(ip) {
    return torExitNodes.includes(ip)
}

function detectPrivacy(ip, asnInfo) {
    const privacy = {
        vpn: false,
        vps: false,
        tor: false,
        hosting: false,
        provider: false
    }

    if (!asnInfo || !asnInfo.asn) return privacy

    const asn = asnInfo.asn.toUpperCase()

    if (vpnAsns.includes(asn)) privacy.vpn = true
    if (vpsAsns.includes(asn)) privacy.vps = true
    if (providerAsns.includes(asn)) privacy.provider = true
    if (inferHosting(asnInfo.name)) privacy.hosting = true
    if (isTor(ip)) privacy.tor = true

    return privacy
}

const app = express()
app.use(express.json({ strict: false }))
app.use(express.text({ type: 'text/*' }))

app.use((req, res, next) => {
    if (typeof req.body === 'string') {
        try { req.body = JSON.parse(req.body) } catch {}
    }
    next()
})

app.post('/', async (req, res) => {
    try {
        const apiKey = req.headers['x-api-key']

        if (!apiKey || apiKey !== API_KEY) {
            if (ENABLE_LOGGING) console.log(`Warn | ${getTimestamp()} | Invalid API key attempt`)
            return res.status(401).json({ error: 'Error | Invalid or missing API key' })
        }

        if (!req.body || typeof req.body !== 'object') {
            if (ENABLE_LOGGING) console.log(`Warn | ${getTimestamp()} | Invalid request body`)
            return res.status(400).json({ error: 'Error | Invalid request body' })
        }

        let { ip } = req.body

        if (!ip || typeof ip !== 'string') {
            if (ENABLE_LOGGING) console.log(`Warn | ${getTimestamp()} | Missing IP field`)
            return res.status(400).json({ error: 'Error | IP field is required' })
        }

        ip = ip.trim().split(':')[0]

        if (!ipv4Regex.test(ip)) {
            if (ENABLE_LOGGING) console.log(`Warn | ${getTimestamp()} | Invalid IP format: ${ip}`)
            return res.status(400).json({ error: 'Error | Invalid IPv4 address format' })
        }

        const geo = cityReader ? cityReader.get(ip) : null
        if (!geo) {
            if (ENABLE_LOGGING) console.log(`Warn | ${getTimestamp()} | No GeoIP data found for ${ip}`)
            return res.status(404).json({ error: 'Error | No GeoIP data found for this IP' })
        }

        let hostname = null
        try {
            const reverse = await dns.reverse(ip)
            hostname = reverse[0] || null
        } catch {}

        const asnData = asnReader ? asnReader.get(ip) : null
        const asn = asnData
            ? {
                asn: `AS${asnData.autonomous_system_number}`,
                name: asnData.autonomous_system_organization,
                network: asnData.network
            }
            : null

        const privacy = detectPrivacy(ip, asn)

        let abuse = null
        try {
            const w = await whois(ip, { timeout: 5000 })
            abuse = {
                address: w.address || null,
                country: w.country || null,
                email: w.abuse || (w.emails ? w.emails[0] : null),
                name: w.org || w.netname || null,
                network: w.netname || null,
                phone: w.phone || null
            }
        } catch {}

        const countryCode = geo.country?.iso_code || null
        const countryInfo = countryCode && countryData[countryCode] ? countryData[countryCode] : null

        const response = {
            message: 'Success | GeoIP data retrieved',
            ip,
            hostname,
            city: geo.city?.names?.en || null,
            region: geo.subdivisions?.[0]?.names?.en || null,
            country: geo.country?.names?.en || null,
            country_code: countryCode,
            continent: geo.continent?.names?.en || null,
            continent_code: geo.continent?.code || null,
            postal_code: geo.postal?.code || null,
            loc: geo.location ? `${geo.location.latitude},${geo.location.longitude}` : null,
            accuracy_radius: geo.location?.accuracy_radius || null,
            timezone: geo.location?.time_zone || null,
            currency: countryInfo?.currency || null,
            languages: countryInfo?.languages || null,
            phone: countryInfo?.phone || null,
            eu: countryInfo ? countryInfo.eu : null,
            asn,
            privacy,
            abuse
        }

        if (ENABLE_LOGGING) console.log(`Info | ${getTimestamp()} | Lookup success for ${ip}`)
        res.json(response)
    } catch (err) {
        if (ENABLE_LOGGING) console.error(`Error | ${getTimestamp()} |`, err)
        res.status(500).json({ error: 'Error | Internal server error' })
    }
})

async function initialize() {
    try {
        console.log(`Info | ${getTimestamp()} | Loading MaxMind databases...`)
        asnReader = await maxmind.open(asnDbPath)
        cityReader = await maxmind.open(cityDbPath)
        
        console.log(`Info | ${getTimestamp()} | Performing initial Tor list update...`)
        await updateTorList()
        setInterval(updateTorList, TOR_UPDATE_INTERVAL * 1000)
        
        app.listen(SERVER_PORT, '0.0.0.0', () => {
            console.log(`Info | ${getTimestamp()} | GeoIP API running on http://localhost:${SERVER_PORT}`)
            console.log(`Info | ${getTimestamp()} | Logging: ${ENABLE_LOGGING ? 'Enabled' : 'Disabled'}`)
            console.log(`Info | ${getTimestamp()} | Tor update interval: ${TOR_UPDATE_INTERVAL}s`)
        })
    } catch (err) {
        console.error(`Error | ${getTimestamp()} | Failed to initialize:`, err.message)
        process.exit(1)
    }
}

initialize()