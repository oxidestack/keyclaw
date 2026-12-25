//! The example tokens of `ClientScopeEvaluateResource` (`generate-example-access-token`, `-id-token`, `-userinfo`):
//! built as a password grant builds them for a throw-away online user session of the user, but never stored or
//! signed; the answer is the token's claims as `JsonSerialization` writes the `AccessToken` / `IDToken` / userinfo
//! map.

use crate::crypto;
use crate::http1::Request;
use crate::realm::Realm;
use crate::realm::model::Client;
use crate::users::{self, User};

use super::password::{access_expiration, access_token};
use super::tokens::{self, Claims, Context, Target};

/// Which example to build.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Example {
    AccessToken,
    IdToken,
    UserInfo,
}

/// The example's JSON, and the access token's audiences (for `validateAudience`).
pub async fn example(
    request: &Request,
    realm: &Realm,
    client: &Client,
    user: &User,
    scope: Option<&str>,
    kind: Example,
    parser: Option<(&Realm, &Client)>,
) -> Result<(String, Vec<String>), String> {
    let mut role_ids = user.role_ids.clone();
    for g in &user.groups {
        role_ids.extend(users::group_role_ids_with_parents(g).await?);
    }
    // No grant type: `getGrantTypeShortcut(null)` is `na`.
    // `parser`: the realm and client the request's dynamic-scope parser is bound to ([`Context::parser`]).
    let mut ctx = Context::parsed_by(realm, client, user, &role_ids, scope, "na", None, parser);
    let sid = crypto::secure_id_b64(18);
    // The throw-away user session's id.
    ctx.session_id = Some(sid.clone());
    tokens::load_mapper_inputs(&mut ctx).await?;
    if kind == Example::UserInfo {
        let mut info = Claims::default();
        if let Err(failure) = tokens::apply_mappers(&ctx, &mut info, Target::UserInfo) {
            return Err(failure.text().into());
        }
        return Ok((
            super::userinfo::user_info_claims(&info, &user.id),
            Vec::new(),
        ));
    }
    let issuer = super::verify::realm_url(request, realm);
    let now_ms = crate::clock::current_time_millis();
    let now = crate::clock::seconds(now_ms);
    let exp = access_expiration(realm, client, now_ms, now, now, false, false);
    let (access, _, _) = access_token(&ctx, &issuer, &sid, now, exp, false)?;
    let audiences = access.aud.clone();
    if kind == Example::AccessToken {
        return Ok((access.to_json(), audiences));
    }
    // `generateIDToken` as `id_token` builds it, unsigned and without `at_hash` (which `build()` adds).
    let mut id = Claims {
        jti: Some(crypto::secure_uuid()),
        typ: Some("ID".into()),
        sub: Some(user.id.clone()),
        aud: vec![client.client_id.clone()],
        iat: Some(now),
        azp: access.azp.clone(),
        iss: access.iss.clone(),
        sid: access.sid.clone(),
        exp: access.exp,
        ..Claims::default()
    };
    if let Err(failure) = tokens::apply_mappers(&ctx, &mut id, Target::Id) {
        return Err(failure.text().into());
    }
    Ok((id.to_json(), audiences))
}
