// Copyright (C) 2026 NodePassProject <https://github.com/NodePassProject>
// SPDX-License-Identifier: GPL-3.0-only

//! Shared carrier configuration for Vector, Egress, and share links.

use super::*;

#[test]
fn morph_defaults_on_and_honors_explicit_values() {
    for scheme in ["vector", "egress", "nowhere"] {
        for (query, enabled) in [("", true), ("morph=0", false), ("morph=1", true)] {
            let url = Url::parse(&format!(
                "{scheme}://0123456789abcdef0123456789abcdef@localhost:2000?{query}"
            ))
            .unwrap();
            let query = query_first(&url, &["morph"]).unwrap();
            let config = PortalClientConfig::parse(&url, &query).unwrap();
            assert_eq!(config.morph_keys.is_some(), enabled, "{url}");
        }
    }
}
