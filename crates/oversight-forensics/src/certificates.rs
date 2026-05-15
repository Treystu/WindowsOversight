use oversight_core::types::*;

/// Audit the Windows certificate store for suspicious root CAs.
pub fn audit_certificate_store() -> Vec<SecurityEvent> {
    let mut events = Vec::new();

    // Use certutil to list non-Microsoft root certificates
    if let Ok(output) = std::process::Command::new("certutil")
        .args(["-store", "Root"])
        .output()
    {
        let text = String::from_utf8_lossy(&output.stdout);
        let mut current_cert = String::new();
        let mut issuer = String::new();

        for line in text.lines() {
            let trimmed = line.trim();

            if trimmed.starts_with("================ Certificate") {
                if !current_cert.is_empty() && !is_known_microsoft_cert(&issuer) {
                    let event = SecurityEvent::new(
                        Severity::Medium,
                        AlertCategory::CertificateAnomaly,
                        EventSource::Forensics,
                        format!("Non-Microsoft Root CA: {}", issuer),
                        format!("Certificate details:\n{}", current_cert),
                    )
                    .with_mitre("T1553.004");

                    events.push(event);
                }
                current_cert.clear();
                issuer.clear();
            }

            current_cert.push_str(trimmed);
            current_cert.push('\n');

            if (trimmed.starts_with("Issuer:") || trimmed.starts_with("Subject:"))
                && issuer.is_empty() {
                    issuer = trimmed.to_string();
                }
        }

        // Handle last certificate
        if !current_cert.is_empty() && !is_known_microsoft_cert(&issuer) {
            let event = SecurityEvent::new(
                Severity::Medium,
                AlertCategory::CertificateAnomaly,
                EventSource::Forensics,
                format!("Non-Microsoft Root CA: {}", issuer),
                format!("Certificate details:\n{}", current_cert),
            )
            .with_mitre("T1553.004");

            events.push(event);
        }
    }

    events
}

fn is_known_microsoft_cert(issuer: &str) -> bool {
    let lower = issuer.to_lowercase();
    lower.contains("microsoft")
        || lower.contains("digicert")
        || lower.contains("verisign")
        || lower.contains("globalsign")
        || lower.contains("comodo")
        || lower.contains("symantec")
        || lower.contains("thawte")
        || lower.contains("geotrust")
        || lower.contains("usertrust")
        || lower.contains("entrust")
        || lower.contains("baltimore")
        || lower.contains("starfield")
        || lower.contains("amazon")
        || lower.contains("google trust")
        || lower.contains("isrg")
        || lower.contains("let's encrypt")
        || lower.contains("sectigo")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_known_microsoft_cert_matches() {
        assert!(is_known_microsoft_cert(
            "Issuer: CN=Microsoft Root Certificate Authority"
        ));
        assert!(is_known_microsoft_cert("CN=DigiCert Global Root CA"));
        assert!(is_known_microsoft_cert("Let's Encrypt Authority X3"));
        assert!(is_known_microsoft_cert("Google Trust Services LLC"));
    }

    #[test]
    fn test_unknown_cert_not_matched() {
        assert!(!is_known_microsoft_cert("Issuer: CN=Attacker Corp Root CA"));
        assert!(!is_known_microsoft_cert("CN=SelfSigned-1234"));
    }

    #[test]
    fn test_case_insensitive() {
        assert!(is_known_microsoft_cert("MICROSOFT"));
        assert!(is_known_microsoft_cert("microsoft"));
        assert!(is_known_microsoft_cert("MiCrOsOfT"));
    }
}
