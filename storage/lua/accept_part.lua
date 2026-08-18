-- KEYS[1]=sess:{id}  KEYS[2]=sess:{id}:parts
-- ARGV[1]=part_n  ARGV[2]=sha  ARGV[3]=now_ms  ARGV[4]=ttl_ms
local status = redis.call('HGET', KEYS[1], 'status')
if status ~= 'PENDING' then return 'NOT_PENDING' end

local prev = redis.call('HGET', KEYS[2], ARGV[1])
if prev == ARGV[2] then
  redis.call('PEXPIRE', KEYS[1], ARGV[4])
  redis.call('PEXPIRE', KEYS[2], ARGV[4])
  return 'DUP_OK'
elseif prev then
  return 'CONFLICT'
end

redis.call('HSET', KEYS[2], ARGV[1], ARGV[2])
redis.call('HSET', KEYS[1], 'last_activity', ARGV[3])
redis.call('PEXPIRE', KEYS[1], ARGV[4])
redis.call('PEXPIRE', KEYS[2], ARGV[4])
return 'STORED'
