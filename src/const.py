VERSION = "v2026.08.01"
# v3 is after consolidating database, v4 is moving to ORM, v5 is moving to constructor, v6 is integrating agent
CONST_COLLECTOR_LISTEN_PORT = 2055
CONST_COLLECTOR_LISTEN_ADDRESS = "0.0.0.0"
CONST_IPFIX_LISTEN_PORT = 4739
CONST_IPFIX_LISTEN_ADDRESS = "0.0.0.0"
CONST_IPFIX_TEMPLATE_LIFETIME = 1800
CONST_IPFIX_MAX_TEMPLATES = 4096
CONST_API_LISTEN_PORT = 8044
CONST_API_LISTEN_ADDRESS = "0.0.0.0"
IS_CONTAINER = 1
CONST_CONFIGURATION_DB = "/database/configuration.db"
CONST_PERFORMANCE_DB = "/database/performance.db"
CONST_EXPLORE_DB = "/database/explore.db"
CONST_LOCALHOSTS_DB = "/database/localhosts.db"
CONST_ACTIONS_DB = "/database/actions.db"
CONST_ALERTS_DB = "/database/alerts.db"
CONST_ALLFLOWS_DB = "/database/allflows.db"
CONST_DEAD_CONNECTION_LOOKBACK_DAYS = 7
CONST_CUSTOMTAGS_DB = "/database/customtags.db"
CONST_DNSQUERIES_DB = "/database/dnsqueries.db"
CONST_DHCPLOGS_DB = "/database/dhcplogs.db"
CONST_DHCPLOG_RETENTION_DAYS = 7
CONST_GEOLOCATION_DB = "/database/geolocation.db"
CONST_IGNORELIST_DB = "/database/ignorelist.db"
CONST_IPASN_DB = "/database/ipasn.db"
CONST_NEWFLOWS_DB = "/database/newflows.db"
CONST_REPUTATIONLIST_DB = "/database/reputationlist.db"
CONST_SERVICES_DB = "/database/services.db"
CONST_TORNODES_DB = "/database/tornodes.db"
CONST_TRAFFICSTATS_DB = "/database/trafficstats.db"
CONST_SENDERSTATS_DB = "/database/senderstats.db"
CONST_SENDERSTATS_RETENTION_HOURS = 100
CONST_SYNTHETICS_DB = "/database/synthetics.db"
CONST_SYNTHETICS_RETENTION_HOURS = 100
CONST_SYNTHETICS_INTERVAL = 6
CONST_SYNTHETICS_PROCESS_BATCH_SIZE = 100
CONST_SYNTHETICS_PROCESS_BUDGET_SECONDS = 30
# CONST_TEST_SOURCE_DB = ['/database/test_source_1.db','/database/test_source_2.db']
TABLE_DB_MAP = {
    "localhosts": CONST_LOCALHOSTS_DB,
    "alerts": CONST_ALERTS_DB,
    "actions": CONST_ACTIONS_DB,
    "trafficstats": CONST_TRAFFICSTATS_DB,
    "senderstats": CONST_SENDERSTATS_DB,
    "synthetics": CONST_SYNTHETICS_DB,
    "configuration": CONST_CONFIGURATION_DB,
    "allflows": CONST_ALLFLOWS_DB,
    "customtags": CONST_CUSTOMTAGS_DB,
    "dnsqueries": CONST_DNSQUERIES_DB,
    "dhcplogs": CONST_DHCPLOGS_DB,
    "explore": CONST_EXPLORE_DB,
    "geolocation": CONST_GEOLOCATION_DB,
    "ignorelist": CONST_IGNORELIST_DB,
    "asn": CONST_IPASN_DB,
    "ipasn": CONST_IPASN_DB,
    "newflows": CONST_NEWFLOWS_DB,
    "reputationlist": CONST_REPUTATIONLIST_DB,
    "services": CONST_SERVICES_DB,
    "tornodes": CONST_TORNODES_DB,
    "dbperformance": CONST_PERFORMANCE_DB,
    "dnskeyvalue": CONST_EXPLORE_DB,
    # Add other mappings as needed
}
CONST_TEST_SOURCE_DB = ["/database/test_source_1.db"]
CONST_SITE = "TESTPPE"
CONST_LINK_LOCAL_RANGE = ["169.254.0.0/16", "fe80::/10"]
CONST_REINITIALIZE_DB = 0
CONST_DATABASE_SCHEMA_VERSION = 25
CONST_CREATE_DBPERFORMANCE_SQL = """
            CREATE TABLE IF NOT EXISTS dbperformance (
                id INTEGER PRIMARY KEY,
                db_name TEXT NOT NULL,
                query TEXT,
                function TEXT,
                execution_time REAL,
                rows_returned INTEGER,
                run_timestamp TEXT
            );
            CREATE INDEX IF NOT EXISTS idx_dbperformance_run_timestamp ON dbperformance (run_timestamp);
            CREATE INDEX IF NOT EXISTS idx_dbperformance_function ON dbperformance (function, execution_time);
    """
CONST_CREATE_DNSKEYVALUE_SQL = """
            CREATE TABLE IF NOT EXISTS dnskeyvalue (
                ip TEXT PRIMARY KEY,
                domain TEXT
            )"""
CONST_CREATE_DHCPLOGS_SQL = """
    CREATE TABLE IF NOT EXISTS dhcplogs (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        timestamp REAL NOT NULL,
        interface TEXT,
        event TEXT NOT NULL,
        dhcp_message TEXT,
        peer TEXT,
        transaction_id TEXT,
        client_mac TEXT,
        reason TEXT,
        details TEXT NOT NULL
    );
    CREATE INDEX IF NOT EXISTS idx_dhcplogs_time ON dhcplogs(timestamp, id);
    CREATE INDEX IF NOT EXISTS idx_dhcplogs_mac ON dhcplogs(client_mac, timestamp);
    CREATE INDEX IF NOT EXISTS idx_dhcplogs_transaction ON dhcplogs(transaction_id, timestamp);
"""
CONST_CREATE_EXPLORE_SQL = """
            CREATE TABLE IF NOT EXISTS explore (
                src_ip TEXT,
                dst_ip TEXT,
                src_ip_int INTEGER,
                dst_ip_int INTEGER,
                dst_port INTEGER,
                protocol TEXT,
                tags TEXT,
                max_last_seen TEXT,
                sum_packets INTEGER,
                sum_bytes INTEGER,
                sum_times_seen INTEGER,
                row_count INTEGER,
                src_dns TEXT,
                dst_dns TEXT,
                src_country TEXT,
                dst_country TEXT,
                src_asn TEXT,
                dst_asn TEXT,
                src_isp TEXT,
                dst_isp TEXT,
                src_sandoname TEXT,
                dst_sandoname TEXT,
                concat TEXT
            );
            CREATE INDEX IF NOT EXISTS idx_explore_src_ip ON explore (src_ip);
            CREATE INDEX IF NOT EXISTS idx_explore_dst_ip ON explore (dst_ip);
            CREATE INDEX IF NOT EXISTS idx_explore_dst_port ON explore (dst_port);
            CREATE INDEX IF NOT EXISTS idx_explore_src_country ON explore (src_country);
            CREATE INDEX IF NOT EXISTS idx_explore_dst_country ON explore (dst_country);
            CREATE INDEX IF NOT EXISTS idx_explore_tags ON explore (tags);
            CREATE INDEX IF NOT EXISTS idx_explore_concat ON explore (concat);
    """
CONST_CREATE_NEWFLOWS_SQL = """
    CREATE TABLE IF NOT EXISTS newflows (
        src_ip TEXT,
        dst_ip TEXT,
        src_port INTEGER,
        dst_port INTEGER,
        protocol INTEGER,
        packets INTEGER,
        bytes INTEGER,
        flow_start TEXT,
        flow_end TEXT,
        last_seen TEXT,
        times_seen INTEGER,
        tags TEXT,
        PRIMARY KEY (src_ip, dst_ip, src_port, dst_port, protocol)
    );
    CREATE TABLE IF NOT EXISTS synthetic_newflows (
        probe_id TEXT PRIMARY KEY,
        sent_hour INTEGER NOT NULL,
        record TEXT NOT NULL
    );
    """

CONST_CREATE_SYNTHETICS_SQL = """
    CREATE TABLE IF NOT EXISTS synthetics (
        protocol TEXT NOT NULL,
        hour INTEGER NOT NULL,
        sent INTEGER NOT NULL DEFAULT 0,
        processed INTEGER NOT NULL DEFAULT 0,
        loss_pct REAL GENERATED ALWAYS AS (
            100.0 * (sent - processed) / NULLIF(sent, 0)
        ) VIRTUAL,
        latency_sum_ms REAL NOT NULL DEFAULT 0,
        latency_min_ms REAL,
        latency_max_ms REAL,
        PRIMARY KEY (protocol, hour)
    );
    CREATE TABLE IF NOT EXISTS synthetic_probes (
        probe_id TEXT PRIMARY KEY,
        collector TEXT NOT NULL,
        exporter_ip TEXT NOT NULL,
        exporter_port INTEGER NOT NULL,
        src_ip TEXT NOT NULL,
        dst_ip TEXT NOT NULL,
        src_port INTEGER NOT NULL,
        dst_port INTEGER NOT NULL,
        protocol INTEGER NOT NULL,
        sent_ns INTEGER NOT NULL,
        sent_hour INTEGER NOT NULL,
        sent_confirmed INTEGER NOT NULL DEFAULT 0,
        completed_ns INTEGER,
        completed INTEGER NOT NULL DEFAULT 0,
        UNIQUE (collector, exporter_ip, exporter_port,
                src_ip, dst_ip, src_port, dst_port, protocol)
    );
    CREATE INDEX IF NOT EXISTS idx_synthetic_probes_hour ON synthetic_probes(sent_hour);
    """

CONST_CREATE_SERVICES_SQL = """
    CREATE TABLE IF NOT EXISTS services (
        port_number INTEGER,
        protocol TEXT,
        service_name TEXT,
        description TEXT,
        PRIMARY KEY (port_number, protocol)
    )"""

CONST_CREATE_ALLFLOWS_SQL = """
    CREATE TABLE IF NOT EXISTS allflows (
        src_ip TEXT,
        dst_ip TEXT,
        src_port INTEGER,
        dst_port INTEGER,
        protocol INTEGER,
        packets INTEGER,
        bytes INTEGER,
        flow_start TEXT,
        flow_end TEXT,
        times_seen INTEGER DEFAULT 1,
        last_seen TEXT,
        tags TEXT,
        PRIMARY KEY (src_ip, dst_ip, src_port, dst_port, protocol)
    );

    CREATE INDEX IF NOT EXISTS idx_allflows_src_ip_tags ON allflows(src_ip);

    CREATE INDEX IF NOT EXISTS idx_allflows_dst_ip_tags ON allflows(dst_ip);

    CREATE INDEX IF NOT EXISTS idx_allflows_flow_dates ON allflows(flow_start, last_seen);

    CREATE INDEX IF NOT EXISTS idx_allflows_last_seen ON allflows(last_seen);
    """

CONST_CREATE_ALERTS_SQL = """
    CREATE TABLE IF NOT EXISTS alerts (
        id TEXT PRIMARY KEY,  -- Primary key based on concatenating ip_address and category
        ip_address TEXT,
        flow TEXT,
        category TEXT,
        alert_enrichment_1 TEXT,
        alert_enrichment_2 TEXT,
        times_seen INTEGER DEFAULT 0,
        first_seen TEXT,
        last_seen TEXT,
        acknowledged INTEGER DEFAULT 0
    );
    CREATE INDEX IF NOT EXISTS idx_alerts_ip_address ON alerts(ip_address);
"""

CONST_CREATE_IGNORELIST_UPDATE_TRIGGER_SQL = """
    CREATE TRIGGER IF NOT EXISTS ignorelist_revision_update
    AFTER UPDATE OF ignorelist_id, ignorelist_src_ip, ignorelist_dst_ip,
                    ignorelist_dst_port, ignorelist_protocol, ignorelist_insert_date,
                    ignorelist_enabled, ignorelist_description, ignorelist_added
    ON ignorelist
    BEGIN
        UPDATE ignorelist_revision SET token = lower(hex(randomblob(32))) WHERE id = 1;
    END;
"""

CONST_CREATE_IGNORELIST_SQL = f"""
    BEGIN;
    CREATE TABLE IF NOT EXISTS ignorelist (
        ignorelist_id TEXT PRIMARY KEY,
        ignorelist_src_ip TEXT,
        ignorelist_dst_ip TEXT,
        ignorelist_dst_port INTEGER,
        ignorelist_protocol INTEGER,
        ignorelist_insert_date TEXT,
        ignorelist_enabled INTEGER DEFAULT 1,
        ignorelist_description TEXT,
        ignorelist_added TEXT,
        first_seen TEXT,
        last_seen TEXT,
        times_seen INTEGER NOT NULL DEFAULT 0,
        packets INTEGER NOT NULL DEFAULT 0,
        bytes INTEGER NOT NULL DEFAULT 0
    );
    CREATE INDEX IF NOT EXISTS idx_ignorelist_enabled ON ignorelist (ignorelist_enabled);
    CREATE TABLE IF NOT EXISTS ignorelist_revision (
        id INTEGER PRIMARY KEY CHECK (id = 1),
        token TEXT NOT NULL
    );
    INSERT OR IGNORE INTO ignorelist_revision (id, token)
    VALUES (1, lower(hex(randomblob(32))));
    CREATE TRIGGER IF NOT EXISTS ignorelist_revision_insert
    AFTER INSERT ON ignorelist
    BEGIN
        UPDATE ignorelist_revision SET token = lower(hex(randomblob(32))) WHERE id = 1;
    END;
    {CONST_CREATE_IGNORELIST_UPDATE_TRIGGER_SQL}
    CREATE TRIGGER IF NOT EXISTS ignorelist_revision_delete
    AFTER DELETE ON ignorelist
    BEGIN
        UPDATE ignorelist_revision SET token = lower(hex(randomblob(32))) WHERE id = 1;
    END;
    COMMIT;
"""

CONST_CREATE_CUSTOMTAGS_SQL = """
    CREATE TABLE IF NOT EXISTS customtags (
        tag_id TEXT PRIMARY KEY,
        src_ip TEXT,
        dst_ip TEXT,
        dst_port INTEGER,
        protocol TEXT,
        tag_name TEXT,
        enabled INTEGER DEFAULT 1,
        added TIMESTAMP DEFAULT (datetime('now', 'localtime')),
        insert_date TIMESTAMP DEFAULT (datetime('now', 'localtime'))
    );
    CREATE INDEX IF NOT EXISTS idx_customtags_enabled ON customtags (enabled);
"""

CONST_CREATE_CONFIG_SQL = """
    CREATE TABLE IF NOT EXISTS configuration (
        key TEXT PRIMARY KEY,
        value INT,
        last_changed TIMESTAMP DEFAULT (datetime('now', 'localtime'))
    )"""

CONST_CREATE_GEOLOCATION_SQL = """
    CREATE TABLE IF NOT EXISTS geolocation (
        network TEXT PRIMARY KEY,
        start_ip INTEGER,
        end_ip INTEGER,
        netmask INTEGER,
        country_name TEXT
    );
    CREATE INDEX IF NOT EXISTS idx_geolocation_ip_range ON geolocation (start_ip, end_ip);
"""

CONST_CREATE_LOCALHOSTS_SQL = """
    CREATE TABLE IF NOT EXISTS localhosts (
        ip_address TEXT PRIMARY KEY,
        first_seen TEXT,
        original_flow TEXT,
        mac_address TEXT,
        mac_vendor TEXT,
        dhcp_hostname TEXT,
        dns_hostname TEXT,
        os_fingerprint TEXT,
        local_description TEXT,
        lease_hostname TEXT,
        lease_hwaddr TEXT,
        lease_clientid TEXT,
        icon TEXT,                -- New column for icon
        tags TEXT,                -- New column for tags
        acknowledged INTEGER DEFAULT 0,
        threat_score INTEGER DEFAULT 1, -- New column for threat score
        alerts_enabled INTEGER DEFAULT 1,
        management_link TEXT,
        last_seen TEXT,
        last_dhcp_discover TEXT,
        whitelisted INTEGER DEFAULT 0,
        total_packets_src INTEGER DEFAULT 0,
        total_packets_dst INTEGER DEFAULT 0,
        total_bytes_src INTEGER DEFAULT 0,
        total_bytes_dst INTEGER DEFAULT 0,
        ip6_address TEXT,
        alert_if_offline INTEGER DEFAULT 1,
        domain_name TEXT,
        docker_host TEXT,
        upstream_devices TEXT NOT NULL DEFAULT '[]'
    );
    CREATE INDEX IF NOT EXISTS idx_localhosts_mac_address ON localhosts (mac_address);
"""

CONST_CREATE_IPASN_SQL = """
        CREATE TABLE IF NOT EXISTS ipasn (
            network TEXT PRIMARY KEY,
            start_ip INTEGER,
            end_ip INTEGER,
            netmask INTEGER,
            asn TEXT,
            isp_name TEXT
        );
        CREATE INDEX IF NOT EXISTS idx_ipasn_ip_range ON ipasn (start_ip, end_ip);
    """

CONST_CREATE_TRAFFICSTATS_SQL = """
    CREATE TABLE IF NOT EXISTS trafficstats (
        ip_address TEXT NOT NULL,
        timestamp TEXT NOT NULL,
        total_packets INTEGER DEFAULT 0,
        total_bytes INTEGER DEFAULT 0,
        PRIMARY KEY (ip_address, timestamp)
    );
    CREATE INDEX IF NOT EXISTS idx_trafficstats_ip_address ON trafficstats(ip_address);"""

CONST_CREATE_SENDERSTATS_SQL = """
    CREATE TABLE IF NOT EXISTS senderstats (
        sender_ip TEXT NOT NULL,
        collector TEXT NOT NULL CHECK (collector IN ('netflow', 'ipfix')),
        timestamp INTEGER NOT NULL,
        packet_count INTEGER NOT NULL DEFAULT 0,
        flow_count INTEGER NOT NULL DEFAULT 0,
        error_count INTEGER NOT NULL DEFAULT 0,
        PRIMARY KEY (sender_ip, collector, timestamp)
    );
    CREATE INDEX IF NOT EXISTS idx_senderstats_timestamp ON senderstats(timestamp);
"""

CONST_CREATE_REPUTATIONLIST_SQL = """
    CREATE TABLE IF NOT EXISTS reputationlist (
        network TEXT PRIMARY KEY,
        start_ip INTEGER,
        end_ip INTEGER,
        netmask INTEGER
    );
    CREATE INDEX IF NOT EXISTS idx_reputationlist_ip_range ON reputationlist (start_ip, end_ip);
"""

CONST_CREATE_TORNODES_SQL = """
    CREATE TABLE IF NOT EXISTS tornodes (
        ip_address TEXT PRIMARY KEY,
        import_date TEXT
    )
"""

CONST_CREATE_DNSQUERIES_SQL = """
CREATE TABLE IF NOT EXISTS dnsqueries (
    id INTEGER,
    client_ip TEXT NOT NULL,
    times_seen INTEGER DEFAULT 0,
    last_seen TEXT,
    first_seen TEXT,
    type TEXT NOT NULL,
    domain TEXT NOT NULL,
    response TEXT,
    datasource TEXT NOT NULL,
    last_refresh TEXT,
    PRIMARY KEY (client_ip, domain, type, datasource),
    UNIQUE (id)
);

CREATE TRIGGER IF NOT EXISTS auto_increment_dnsqueries_id
AFTER INSERT ON dnsqueries
BEGIN
    UPDATE dnsqueries
    SET id = (SELECT COALESCE(MAX(id), 0) + 1 FROM dnsqueries)
    WHERE rowid = NEW.rowid AND id IS NULL;
END;
"""

CONST_CREATE_ACTIONS_SQL = """
    CREATE TABLE IF NOT EXISTS actions (
    action_id INTEGER PRIMARY KEY AUTOINCREMENT,
    action_text TEXT,
    acknowledged INTEGER DEFAULT 0,
    insert_date TEXT DEFAULT (datetime('now', 'localtime'))
    )
"""

CONST_INSTALL_CONFIGS = [
    ("NewHostsDetection", 1),
    ("OfflineHostDetection", 1),
    ("LocalFlowsDetection", 0),
    ("RouterFlowsDetection", 0),
    ("ForeignFlowsDetection", 0),
    ("NewOutboundDetection", 0),
    ("NewInboundDetection", 0),
    ("GeolocationFlowsDetection", 0),
    ("BypassLocalDnsDetection", 0),
    ("IncorrectAuthoritativeDnsDetection", 0),
    ("BypassLocalNtpDetection", 0),
    (
        "IncorrectNtpStratumDetection",
        "0",
    ),  # was misspelled IncorrectNtpStratrumDetection
    ("ApprovedLocalNtpServersList", ""),
    ("ApprovedLocalDnsServersList", ""),
    ("ApprovedAuthoritativeDnsServersList", ""),
    ("ApprovedNtpStratumServersList", ""),
    (
        "BannedCountryList",
        "North Korea,Iran,Russia,Ukraine,Georgia,Armenia,Azerbaijan,Belarus,Syria,Venezuela,Cuba,Myanmar,Afghanistan",
    ),
    ("LocalNetworks", "[]"),
    ("ManagementNetworks", "[]"),
    ("TelegramBotToken", ""),
    ("TelegramChatId", ""),
    ("DiscordWebhookUrl", ""),
    ("ScheduleProcessor", "1"),
    ("StartCollector", "1"),
    ("StartIpfixCollector", "1"),
    ("StartSynthetics", "1"),
    ("CleanNewFlows", "1"),
    ("DeadConnectionDetection", "0"),
    ("IgnoreListEntries", "[]"),
    ("DnsResolverTimeout", 3),
    ("DnsResolverRetries", 1),
    ("PiholeUrl", ""),
    ("PiholeApiKey", ""),
    ("PiholeFetchInterval", "3600"),
    ("AdGuardUrl", ""),
    ("AdGuardUsername", ""),
    ("AdGuardPassword", ""),
    ("StoreAdGuardDnsQueryHistory", "0"),
    ("MirenUrl", ""),
    ("StoreMirenDnsQueryHistory", "0"),
    ("DiscoveryReverseDns", "0"),
    ("DiscoveryPiholeDhcp", "0"),
    ("EnableLocalDiscoveryProcess", "0"),
    ("DiscoveryProcessRunInterval", "28800"),
    ("DiscoveryNmapOsFingerprint", 0),
    ("ReputationUrl", "https://iplists.firehol.org/files/firehol_level1.netset"),
    ("ReputationListRemove", "192.168.0.0/16,0.0.0.0/8,224.0.0.0/3,169.254.0.0/16"),
    ("ReputationListDetection", "0"),
    ("DhcpPassiveMonitoring", "0"),
    ("VpnTrafficDetection", "0"),
    ("ApprovedVpnServersList", ""),
    ("RemoveBroadcastFlows", 1),
    ("HighRiskPortDetection", "0"),
    ("BandwidthAnomalyDetection", "0"),
    ("BandwidthAnomalyMuliplierThreshold", "10"),
    ("HighRiskPorts", "135,137,138,139,445,25,587,22,23,3389"),
    ("MaxUniqueDestinations", "30"),
    ("ManyDestinationsDetection", "0"),
    ("MaxPortsPerDestination", "15"),
    ("PortScanDetection", "0"),
    ("TorFlowDetection", "0"),
    ("TorNodesUrl", "https://www.dan.me.uk/torlist/?full"),
    ("HighBandwidthFlowDetection", "0"),
    ("MaxPackets", 30000),
    ("MaxBytes", 30000000),
    ("StorePiHoleDnsQueryHistory", "0"),
    ("SendDeviceClassificationsToHomelabApi", "0"),
    ("CollectorProcessingInterval", "60"),
    ("CollectorBacklogMax", "10000"),
    ("CollectorBatchSize", "1000"),
    ("SendErrorsToCloudApi", "0"),
    ("RemoveMulticastFlows", "1"),
    ("TagEntries", "[]"),
    ("AlertOnCustomTagList", ""),
    ("RogueDhcpDetection", "0"),
    ("ApprovedDhcpServersList", ""),
    ("AlertOnCustomTags", "0"),
    ("SendConfigurationToCloudApi", "0"),
    ("ApprovedHighRiskDestinations", ""),
    ("MaxMindAPIKey", ""),
    ("OtherNetworks", ""),
    ("RemoveLinkLocalFlows", "1"),
    ("ImportServicesList", "1"),
    ("TelegramEnabled", "0"),
    ("DiscordEnabled", "0"),
    ("ImportAsnDatabase", "1"),
    ("PiHoleDnsFetchRecordSize", "10000"),
    ("PiHoleDnsFetchInterval", "3600"),
    ("TrafficStatsPurgeIntervalDays", "31"),
    ("SinkHoleDns", "0"),
    ("DhcpServer", "0"),
    ("DnsResponseLookupResolver", ""),
    ("PerformDnsResponseLookupsForInvestigations", "0"),
    ("WriteLogFile", "0"),
    ("WriteNewFlowsToCsv", "0"),
    ("ProcessRunInterval", "60"),
    ("IntegrationFetchInterval", "86400"),
    ("DatabaseSchemaVersion", str(CONST_DATABASE_SCHEMA_VERSION)),
]
