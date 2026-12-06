// Application monopage : aucun rendu côté serveur, aucune pré-génération.
// Le backend Rust est le seul serveur en production, et il sert ces fichiers
// statiques tels quels.
export const ssr = false;
export const prerender = false;
export const trailingSlash = 'never';
