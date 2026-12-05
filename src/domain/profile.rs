use serde::{Deserialize, Serialize};

use super::errors::{PortixError, Result};

#[derive(Clone, Deserialize, Serialize)]
pub struct SshProfile {
    pub id: String,
    pub name: String,
    pub host: String,
    pub port: u16,
    pub username: String,
    pub password: Option<String>,
    pub private_key_path: Option<String>,
    /// Passphrase for an encrypted private key.
    pub key_passphrase: Option<String>,
    /// Server to tunnel through first (`ssh -J`); may itself have a jump host.
    pub jump_host: Option<Box<SshProfile>>,
    /// Let the server use the local ssh-agent (`ssh -A`). Only for servers
    /// you trust: their root can use your keys while you are connected.
    #[serde(default)]
    pub forward_agent: bool,
    /// Run this in the PTY instead of the login shell (`ssh -t host cmd`).
    /// The shell never reads it, so it stays out of the server's history.
    #[serde(default)]
    pub command: Option<String>,
}

/// Secrets are wiped from memory when the profile is dropped. Copies made
/// while authenticating (inside russh) are out of reach.
impl Drop for SshProfile {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.password.zeroize();
        self.key_passphrase.zeroize();
    }
}

/// Secrets print as `<redacted>` so a stray `{:?}` never leaks them.
impl std::fmt::Debug for SshProfile {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let redact = |s: &Option<String>| s.as_ref().map(|_| "<redacted>");
        f.debug_struct("SshProfile")
            .field("id", &self.id)
            .field("name", &self.name)
            .field("host", &self.host)
            .field("port", &self.port)
            .field("username", &self.username)
            .field("password", &redact(&self.password))
            .field("private_key_path", &self.private_key_path)
            .field("key_passphrase", &redact(&self.key_passphrase))
            .field("jump_host", &self.jump_host)
            .field("forward_agent", &self.forward_agent)
            .field("command", &self.command)
            .finish()
    }
}

impl SshProfile {
    pub fn socket_addr(&self) -> (String, u16) {
        (self.host.clone(), self.port)
    }

    pub fn validate(&self) -> Result<()> {
        if self.id.trim().is_empty() {
            return Err(PortixError::InvalidProfile(
                "profile id is required".to_owned(),
            ));
        }
        if self.host.trim().is_empty() {
            return Err(PortixError::InvalidProfile("host is required".to_owned()));
        }
        if self.username.trim().is_empty() {
            return Err(PortixError::InvalidProfile(
                "username is required".to_owned(),
            ));
        }
        if self.port == 0 {
            return Err(PortixError::InvalidProfile(
                "port must be greater than 0".to_owned(),
            ));
        }
        // No password and no key path means ssh-agent authentication.
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn valid_profile() -> SshProfile {
        SshProfile {
            id: "profile-1".to_owned(),
            name: "Production".to_owned(),
            host: "192.168.1.10".to_owned(),
            port: 22,
            username: "deploy".to_owned(),
            password: Some("secret".to_owned()),
            private_key_path: None,
            key_passphrase: None,
            jump_host: None,
            forward_agent: false,
            command: None,
        }
    }

    #[test]
    fn debug_redacts_secrets() {
        let mut jump = valid_profile();
        jump.password = Some("hunter2".to_owned());
        jump.key_passphrase = Some("hunter2".to_owned());
        let mut profile = jump.clone();
        profile.jump_host = Some(Box::new(jump));

        let out = format!("{profile:?}");
        assert!(!out.contains("hunter2"));
        assert!(out.contains("<redacted>"));
    }

    #[test]
    fn validate_accepts_password_auth_profile() {
        assert!(valid_profile().validate().is_ok());
    }

    #[test]
    fn validate_rejects_missing_host() {
        let mut profile = valid_profile();
        profile.host.clear();

        assert!(profile.validate().is_err());
    }

    #[test]
    fn validate_allows_agent_auth_without_password_or_key() {
        let mut profile = valid_profile();
        profile.password = None;

        assert!(profile.validate().is_ok());
    }
}
