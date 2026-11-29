//! Web Push on the devices page: the channel's part the pages need, and
//! the checks on what a browser hands in.

use async_trait::async_trait;

use countersign_core::PushSubscription;

/// What the devices page needs from the Web Push channel.
#[async_trait]
pub trait WebPush: Send + Sync {
    /// The VAPID public key browsers subscribe with, base64url.
    fn public_key(&self) -> &str;
    /// Push a test notification that opens `web_url`; the error is for people.
    async fn test(&self, sub: &PushSubscription, web_url: &str) -> Result<(), String>;
}

#[cfg(feature = "channel-webpush")]
#[async_trait]
impl WebPush for countersign_channel_webpush::WebPushChannel {
    fn public_key(&self) -> &str {
        self.vapid_public_key()
    }

    async fn test(&self, sub: &PushSubscription, web_url: &str) -> Result<(), String> {
        countersign_channel_webpush::WebPushChannel::test(self, sub, web_url).await
    }
}

/// The host a push endpoint points at, to tell devices apart.
pub(super) fn endpoint_host(endpoint: &str) -> String {
    reqwest::Url::parse(endpoint).ok().and_then(|u| u.host_str().map(str::to_owned)).unwrap_or_default()
}

/// Validate a browser Web Push endpoint URL and guard against SSRF to
/// loopback, private, link-local, or unspecified addresses.
pub(super) async fn validate_push_endpoint(endpoint: &str) -> Result<(), &'static str> {
    if endpoint.len() > 2048 || endpoint.contains('@') {
        return Err("push endpoint must be a valid https:// URL");
    }
    let parsed = reqwest::Url::parse(endpoint).map_err(|_| "push endpoint must be a valid https:// URL")?;
    if parsed.scheme() != "https" || !parsed.username().is_empty() || parsed.password().is_some() {
        return Err("push endpoint must be a valid https:// URL");
    }
    let Some(host) = parsed.host_str() else {
        return Err("push endpoint must include a host");
    };
    let lower = host.to_ascii_lowercase();
    if matches!(lower.rsplit('.').next(), Some("localhost" | "local" | "internal")) {
        return Err("push endpoint host is not allowed");
    }
    if let Ok(ip) = host.trim_matches(|c| c == '[' || c == ']').parse::<std::net::IpAddr>() {
        if !is_public_ip(ip) {
            return Err("push endpoint must not target a private or loopback address");
        }
        return Ok(());
    }
    let port = parsed.port_or_known_default().unwrap_or(443);
    if let Ok(addrs) = tokio::net::lookup_host((host, port)).await {
        for addr in addrs {
            if !is_public_ip(addr.ip()) {
                return Err("push endpoint resolved to a private or loopback address");
            }
        }
    }
    Ok(())
}

fn is_public_ip(ip: std::net::IpAddr) -> bool {
    match ip {
        std::net::IpAddr::V4(v4) => {
            !(v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_broadcast()
                || v4.is_documentation()
                || v4.is_unspecified()
                || v4.is_multicast()
                // Carrier-grade NAT 100.64.0.0/10
                || (v4.octets()[0] == 100 && (v4.octets()[1] & 0b1100_0000) == 64))
        }
        std::net::IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_public_ip(std::net::IpAddr::V4(v4));
            }
            !(v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || (v6.segments()[0] & 0xfe00) == 0xfc00 // unique local fc00::/7
                || (v6.segments()[0] & 0xffc0) == 0xfe80) // link-local fe80::/10
        }
    }
}
