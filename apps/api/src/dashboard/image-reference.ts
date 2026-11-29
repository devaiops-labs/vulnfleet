/** "registry/repository:tag", or "@digest" when there is no tag. Empty parts are omitted. */
export function imageReference(image: {
  registry: string;
  repository: string;
  tag: string;
  digest: string;
}): string {
  const base = image.registry ? `${image.registry}/${image.repository}` : image.repository;
  if (image.tag) return `${base}:${image.tag}`;
  if (image.digest) return `${base}@${image.digest}`;
  return base;
}
