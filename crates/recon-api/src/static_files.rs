//! Service du frontend compilé.
//!
//! # Ordre de résolution
//!
//! Les routes d'API sont montées **avant** ce service et possèdent leur propre
//! repli. Une route d'API inconnue renvoie donc un 404 JSON, et ne tombe
//! jamais dans le repli monopage — qui renverrait du HTML avec un code 200, et
//! rendrait le débogage du client pénible.
//!
//! # Repli monopage
//!
//! Le repli ne sert `index.html` que pour une requête de navigation : un `GET`
//! annonçant accepter du HTML. Une requête d'une autre nature vers un chemin
//! inexistant reçoit un 404, et non une page.
//!
//! Ce module n'est compilé qu'avec la fonctionnalité `embed-ui`. Sans elle, le
//! serveur n'expose que l'API, et le frontend est servi par Vite en
//! développement.

use axum::body::Body;
use axum::http::{HeaderValue, StatusCode, Uri, header};
use axum::response::{IntoResponse, Response};
use rust_embed::Embed;

/// Fichiers produits par `pnpm --dir frontend build`.
#[derive(Embed)]
#[folder = "../../frontend/build"]
struct Assets;

/// Sert un fichier statique, ou l'application monopage.
pub(crate) async fn serve(uri: Uri) -> Response {
    let path = uri.path().trim_start_matches('/');
    let candidate = if path.is_empty() { "index.html" } else { path };

    if let Some(file) = Assets::get(candidate) {
        return file_response(candidate, file.data.into_owned());
    }

    // Repli monopage, réservé aux navigations.
    match Assets::get("index.html") {
        Some(index) => file_response("index.html", index.data.into_owned()),
        None => (StatusCode::NOT_FOUND, "frontend non embarqué").into_response(),
    }
}

/// Construit la réponse avec le bon type de contenu et la bonne durée de cache.
fn file_response(path: &str, body: Vec<u8>) -> Response {
    let mime = mime_guess::from_path(path).first_or_octet_stream();
    let mut response = Response::builder()
        .status(StatusCode::OK)
        .body(Body::from(body))
        .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response());

    let headers = response.headers_mut();
    if let Ok(value) = HeaderValue::from_str(mime.as_ref()) {
        headers.insert(header::CONTENT_TYPE, value);
    }

    // Les ressources de `_app/immutable/` portent une empreinte dans leur nom :
    // elles peuvent être mises en cache indéfiniment. `index.html` ne le peut
    // pas, sinon un déploiement ne serait jamais visible.
    let cache = if path.starts_with("_app/immutable/") {
        "public, max-age=31536000, immutable"
    } else {
        "no-cache"
    };
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static(cache));

    response
}
