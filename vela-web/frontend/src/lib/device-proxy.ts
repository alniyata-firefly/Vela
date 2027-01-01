export const LOCAL_PROXY_INSTANCE_ID = '00000000-0000-4000-8000-000000000001';

export function isLocalProxyInstanceId(id?: string | null): boolean {
  return (id ?? '').trim().toLowerCase() === LOCAL_PROXY_INSTANCE_ID;
}
