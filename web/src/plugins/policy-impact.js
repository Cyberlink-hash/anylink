import axios from 'axios';

export async function saveWithImpact(vm, url, body, options = {}) {
  const payload = body == null ? null : JSON.parse(JSON.stringify(body));
  const params = { ...options.params, impact: 1 };
  const preview = await axios.post(url, payload, { params });
  if (preview.data.code !== 0) return preview;
  // Older servers ignore impact=1 and have already processed the request.
  const { users, sessions } = preview.data.data || {};
  if (!Number.isInteger(users) || !Number.isInteger(sessions)) return preview;
  if (sessions > 0) {
    await vm.$confirm(
      '预计影响 ' + users + ' 人，共 ' + sessions + ' 个会话（含休眠）。保存后这些会话将失效，用户需重新登录。',
      '确认断开受影响的会话', { type: 'warning', confirmButtonText: '确认并保存' }
    );
  }
  return axios.post(url, payload, options);
}
