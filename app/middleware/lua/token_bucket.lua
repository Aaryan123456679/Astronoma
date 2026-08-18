-- KEYS[1] = rl:{principal_id}
-- ARGV[1] = now_ms   ARGV[2] = capacity   ARGV[3] = refill_per_s
local key   = KEYS[1]
local now   = tonumber(ARGV[1])
local cap   = tonumber(ARGV[2])
local rate  = tonumber(ARGV[3])
local data  = redis.call('HMGET', key, 'tokens', 'ts')
local tokens = tonumber(data[1])
local ts     = tonumber(data[2])
if tokens == nil then tokens = cap; ts = now end
local elapsed = (now - ts) / 1000.0
tokens = math.min(cap, tokens + elapsed * rate)
if tokens >= 1.0 then
  tokens = tokens - 1.0
  redis.call('HSET', key, 'tokens', tokens, 'ts', now)
  redis.call('PEXPIRE', key, 60000)
  return {1, 0}
else
  local need = 1.0 - tokens
  local retry = math.ceil(need / rate)
  redis.call('HSET', key, 'tokens', tokens, 'ts', now)
  redis.call('PEXPIRE', key, 60000)
  return {0, retry}
end
