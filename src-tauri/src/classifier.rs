/// Fast zero-regex User-Agent, Bot, and Security Threat classifier.

#[derive(Debug, Clone, Copy)]
pub struct ClientInfo {
    pub is_bot: bool,
    pub bot_name: &'static str,
    pub bot_category: &'static str,
    pub browser: &'static str,
    pub os: &'static str,
    pub device: &'static str,
}

/// Classifies User-Agent into Bot/Human, Bot category, Browser, OS, and Device type.
pub fn classify_user_agent(ua: &str) -> ClientInfo {
    if ua.is_empty() || ua == "-" {
        return ClientInfo {
            is_bot: true,
            bot_name: "Empty UA",
            bot_category: "Suspicious / Empty UA",
            browser: "Unknown",
            os: "Unknown",
            device: "Bot",
        };
    }

    let lower = ua.to_ascii_lowercase();

    // 1. Security Scanners (check first so they are prioritized in security metrics)
    if let Some(name) = detect_security_scanner(&lower) {
        return ClientInfo {
            is_bot: true,
            bot_name: name,
            bot_category: "Security Scanner",
            browser: "Bot",
            os: "Unknown",
            device: "Bot",
        };
    }

    // 2. AI Crawlers
    if let Some(name) = detect_ai_crawler(&lower) {
        return ClientInfo {
            is_bot: true,
            bot_name: name,
            bot_category: "AI Crawler",
            browser: "Bot",
            os: "Unknown",
            device: "Bot",
        };
    }

    // 3. Search Engine Bots
    if let Some(name) = detect_search_bot(&lower) {
        return ClientInfo {
            is_bot: true,
            bot_name: name,
            bot_category: "Search Engine",
            browser: "Bot",
            os: "Unknown",
            device: "Bot",
        };
    }

    // 4. Social & Link Preview Bots
    if let Some(name) = detect_social_bot(&lower) {
        return ClientInfo {
            is_bot: true,
            bot_name: name,
            bot_category: "Social / Preview",
            browser: "Bot",
            os: "Unknown",
            device: "Bot",
        };
    }

    // 5. Monitoring & Uptime Checks
    if let Some(name) = detect_monitoring_bot(&lower) {
        return ClientInfo {
            is_bot: true,
            bot_name: name,
            bot_category: "Monitoring",
            browser: "Bot",
            os: "Unknown",
            device: "Bot",
        };
    }

    // 6. Scripts / HTTP Libraries / Headless
    if let Some(name) = detect_script_client(&lower) {
        return ClientInfo {
            is_bot: true,
            bot_name: name,
            bot_category: "Script / HTTP Client",
            browser: "Bot",
            os: "Unknown",
            device: "Bot",
        };
    }

    // 7. Generic Bot fallback
    if lower.contains("bot")
        || lower.contains("crawler")
        || lower.contains("spider")
        || lower.contains("scraper")
        || lower.contains("slurp")
        || lower.contains("archiver")
        || lower.contains("fetcher")
    {
        return ClientInfo {
            is_bot: true,
            bot_name: "Other Bot",
            bot_category: "Other Bot",
            browser: "Bot",
            os: "Unknown",
            device: "Bot",
        };
    }

    // Human client classification
    let browser = if lower.contains("edg/") || lower.contains("edge/") || lower.contains("edga/") || lower.contains("edgios/") {
        "Edge"
    } else if lower.contains("opr/") || lower.contains("opera") {
        "Opera"
    } else if lower.contains("samsungbrowser") {
        "Samsung Internet"
    } else if lower.contains("firefox/") || lower.contains("fxios/") {
        "Firefox"
    } else if lower.contains("chrome/") || lower.contains("crios/") {
        "Chrome"
    } else if lower.contains("safari/") {
        "Safari"
    } else if lower.contains("trident/") || lower.contains("msie") {
        "IE"
    } else {
        "Other"
    };

    let os = if lower.contains("windows") {
        "Windows"
    } else if lower.contains("iphone") || lower.contains("ipad") || lower.contains("ipod") {
        "iOS"
    } else if lower.contains("android") {
        "Android"
    } else if lower.contains("mac os x") || lower.contains("macintosh") {
        "macOS"
    } else if lower.contains("cros") {
        "ChromeOS"
    } else if lower.contains("linux") {
        "Linux"
    } else {
        "Other"
    };

    let device = if lower.contains("ipad") || lower.contains("tablet") || (lower.contains("android") && !lower.contains("mobile")) {
        "Tablet"
    } else if lower.contains("mobile") || lower.contains("iphone") || lower.contains("ipod") || lower.contains("android") {
        "Mobile"
    } else {
        "Desktop"
    };

    ClientInfo {
        is_bot: false,
        bot_name: "",
        bot_category: "",
        browser,
        os,
        device,
    }
}

#[inline]
fn detect_security_scanner(lower: &str) -> Option<&'static str> {
    const RULES: &[(&str, &str)] = &[
        ("sqlmap", "sqlmap"),
        ("nikto", "Nikto"),
        ("nmap", "Nmap"),
        ("masscan", "Masscan"),
        ("nuclei", "Nuclei"),
        ("zgrab", "ZGrab"),
        ("acunetix", "Acunetix"),
        ("nessus", "Nessus"),
        ("wpscan", "WPScan"),
        ("dirbuster", "DirBuster"),
        ("gobuster", "Gobuster"),
        ("ffuf", "ffuf"),
        ("censys", "CensysInspect"),
        ("shodan", "Shodan"),
        ("expanse", "Palo Alto Expanse"),
        ("internetmeasurement", "InternetMeasurement"),
        ("l9explore", "LeakIX"),
        ("l9tcpid", "LeakIX"),
    ];
    for &(pat, name) in RULES {
        if lower.contains(pat) {
            return Some(name);
        }
    }
    None
}

#[inline]
fn detect_ai_crawler(lower: &str) -> Option<&'static str> {
    const RULES: &[(&str, &str)] = &[
        ("gptbot", "GPTBot"),
        ("oai-searchbot", "OAI-SearchBot"),
        ("chatgpt-user", "ChatGPT-User"),
        ("claudebot", "ClaudeBot"),
        ("claude-web", "Claude-Web"),
        ("anthropic-ai", "Anthropic-AI"),
        ("bytespider", "Bytespider"),
        ("perplexitybot", "PerplexityBot"),
        ("ccbot", "CommonCrawl (CCBot)"),
        ("google-extended", "Google-Extended"),
        ("meta-externalagent", "Meta-ExternalAgent"),
        ("amazonbot", "Amazonbot"),
        ("diffbot", "Diffbot"),
        ("cohere-ai", "Cohere-AI"),
    ];
    for &(pat, name) in RULES {
        if lower.contains(pat) {
            return Some(name);
        }
    }
    None
}

#[inline]
fn detect_search_bot(lower: &str) -> Option<&'static str> {
    const RULES: &[(&str, &str)] = &[
        ("googlebot", "Googlebot"),
        ("google-inspectiontool", "Google Inspection"),
        ("adsbot-google", "AdsBot-Google"),
        ("bingbot", "Bingbot"),
        ("msnbot", "MSNBot"),
        ("yandexbot", "YandexBot"),
        ("baiduspider", "Baiduspider"),
        ("duckduckbot", "DuckDuckBot"),
        ("applebot", "Applebot"),
        ("sogou", "Sogou Spider"),
        ("exabot", "Exabot"),
        ("seznambot", "SeznamBot"),
        ("naverbot", "NaverBot"),
        ("yeti", "Naver Yeti"),
        ("ahrefsbot", "AhrefsBot"),
        ("semrushbot", "SemrushBot"),
        ("mj12bot", "Majestic (MJ12Bot)"),
        ("dotbot", "Moz DotBot"),
        ("petalbot", "PetalBot"),
        ("dataforseobot", "DataForSeoBot"),
    ];
    for &(pat, name) in RULES {
        if lower.contains(pat) {
            return Some(name);
        }
    }
    None
}

#[inline]
fn detect_social_bot(lower: &str) -> Option<&'static str> {
    const RULES: &[(&str, &str)] = &[
        ("facebookexternalhit", "Facebook Crawler"),
        ("facebot", "Facebook Bot"),
        ("twitterbot", "Twitterbot"),
        ("slackbot", "Slackbot"),
        ("discordbot", "Discordbot"),
        ("linkedinbot", "LinkedInBot"),
        ("whatsapp", "WhatsApp"),
        ("telegrambot", "TelegramBot"),
        ("linespider", "LINE Preview"),
        ("pinterestbot", "PinterestBot"),
        ("hatena", "Hatena Bookmark"),
    ];
    for &(pat, name) in RULES {
        if lower.contains(pat) {
            return Some(name);
        }
    }
    None
}

#[inline]
fn detect_monitoring_bot(lower: &str) -> Option<&'static str> {
    const RULES: &[(&str, &str)] = &[
        ("uptimerobot", "UptimeRobot"),
        ("pingdom", "Pingdom"),
        ("datadog", "Datadog"),
        ("site24x7", "Site24x7"),
        ("statuscake", "StatusCake"),
        ("newrelic", "NewRelic"),
        ("prometheus", "Prometheus"),
        ("healthcheck", "HealthCheck"),
        ("elb-healthchecker", "AWS ELB HealthCheck"),
        ("kube-probe", "Kubernetes Probe"),
        ("better stack", "Better Stack"),
        ("mackerel", "Mackerel"),
    ];
    for &(pat, name) in RULES {
        if lower.contains(pat) {
            return Some(name);
        }
    }
    None
}

#[inline]
fn detect_script_client(lower: &str) -> Option<&'static str> {
    const RULES: &[(&str, &str)] = &[
        ("curl/", "curl"),
        ("wget/", "wget"),
        ("python-requests", "python-requests"),
        ("python-urllib", "python-urllib"),
        ("aiohttp", "aiohttp"),
        ("httpx", "httpx"),
        ("go-http-client", "Go-http-client"),
        ("axios/", "axios"),
        ("node-fetch", "node-fetch"),
        ("undici", "Node undici"),
        ("java/", "Java HTTP"),
        ("okhttp", "OkHttp"),
        ("apache-httpclient", "Apache HttpClient"),
        ("libwww-perl", "libwww-perl"),
        ("ruby", "Ruby HTTP"),
        ("php/", "PHP HTTP"),
        ("guzzlehttp", "GuzzleHttp"),
        ("scrapy", "Scrapy"),
        ("headlesschrome", "HeadlessChrome"),
        ("phantomjs", "PhantomJS"),
        ("playwright", "Playwright"),
        ("puppeteer", "Puppeteer"),
    ];
    for &(pat, name) in RULES {
        if lower.contains(pat) {
            return Some(name);
        }
    }
    None
}

/// Detects WAF-like suspicious requests / attack probes from path and client info.
/// Returns a static threat category name if suspicious.
#[inline]
pub fn detect_security_threat(raw_path: &str, client: &ClientInfo) -> Option<&'static str> {
    if client.bot_category == "Security Scanner" {
        return Some("Security Scanner UA");
    }

    let lower = raw_path.to_ascii_lowercase();

    // Path Traversal
    if lower.contains("../")
        || lower.contains("..\\")
        || lower.contains("..%2f")
        || lower.contains("%2e%2e/")
        || lower.contains("%2e%2e%2f")
        || lower.contains("/etc/passwd")
        || lower.contains("/etc/shadow")
        || lower.contains("win.ini")
        || lower.contains("boot.ini")
    {
        return Some("Path Traversal");
    }

    // SQL Injection
    if lower.contains("union%20select")
        || lower.contains("union+select")
        || lower.contains("union select")
        || lower.contains("information_schema")
        || lower.contains("benchmark(")
        || lower.contains("sleep(")
        || lower.contains("waitfor%20delay")
        || lower.contains("' or '1'='1")
        || lower.contains("%27%20or%20%271%27%3d%271")
        || lower.contains("1=1--")
        || lower.contains("or%201=1")
    {
        return Some("SQL Injection");
    }

    // XSS Attempt
    if lower.contains("<script")
        || lower.contains("%3cscript")
        || lower.contains("javascript:")
        || lower.contains("onerror=")
        || lower.contains("onload=")
        || lower.contains("document.cookie")
        || lower.contains("alert(")
    {
        return Some("XSS Attempt");
    }

    // Shell / RCE Probe
    if lower.contains("/cgi-bin/")
        || lower.contains("jndi:ldap")
        || lower.contains("jndi:rmi")
        || lower.contains("vendor/phpunit")
        || lower.contains("eval-stdin.php")
        || lower.contains("/boaform/")
        || lower.contains("invokefunction")
        || lower.contains("base64_decode")
        || lower.contains("cmd=cat")
        || lower.contains("cmd=whoami")
        || lower.contains("/shell.php")
    {
        return Some("Shell / RCE Probe");
    }

    // Sensitive File / Secret Probe
    if lower.contains("/.env")
        || lower.contains("/.git/")
        || lower.ends_with("/.git")
        || lower.contains("/.svn/")
        || lower.contains("/.aws/")
        || lower.contains("/.htaccess")
        || lower.contains("/.htpasswd")
        || lower.contains("wp-config")
        || lower.contains("phpinfo")
        || lower.contains("/server-status")
        || lower.contains("/actuator/env")
        || lower.contains("/backup.sql")
        || lower.contains("/dump.sql")
        || lower.contains("/config.php.bak")
    {
        return Some("Sensitive File Probe");
    }

    // WordPress / CMS / Admin Scan
    if lower.contains("/wp-login.php")
        || lower.contains("/xmlrpc.php")
        || lower.contains("/wp-admin")
        || lower.contains("/wp-includes")
        || lower.contains("/phpmyadmin")
        || lower.contains("/pma/")
        || lower.contains("/adminer")
        || lower.contains("/wlwmanifest.xml")
    {
        return Some("WordPress / CMS Scan");
    }

    None
}
