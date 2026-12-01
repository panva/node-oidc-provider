export function grantedResourceScope(grant, resourceServer, scopes) {
  return grant.getResourceScopeFiltered(
    resourceServer.identifier(),
    [...scopes].filter(Set.prototype.has.bind(resourceServer.scopes)),
  );
}

export default (grant, requestParamScopes, resources) => {
  const combinedScope = new Set(grant.getOIDCScopeFiltered(requestParamScopes).split(' '));

  for (const resource of resources) {
    if (resource === undefined) continue;
    // CIBA completion uses the stored resource identifiers.
    const scope = typeof resource === 'string'
      ? grant.getResourceScopeFiltered(resource, requestParamScopes)
      : grantedResourceScope(grant, resource, requestParamScopes);
    for (const value of scope.split(' ')) combinedScope.add(value);
  }

  combinedScope.delete('');
  return combinedScope;
};
