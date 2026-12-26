//! Fixed stderr lines shared by commands. Text only; no tokens.

/// Printed when a refresh token was issued and then not stored.
///
/// Logout revokes a refresh token it still holds. This line is the one that
/// was dropped, so a later logout cannot send it to the issuer.
pub const REFRESH_TOKEN_MAY_BE_LIVE: &str =
    "fi-token: a refresh token may still be live at the issuer; it was not stored";
