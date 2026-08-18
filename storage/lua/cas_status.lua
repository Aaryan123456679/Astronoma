-- KEYS[1]=sess:{id}
-- ARGV[1]=from_status  ARGV[2]=to_status
local cur = redis.call('HGET', KEYS[1], 'status')
if cur ~= ARGV[1] then return 0 end
redis.call('HSET', KEYS[1], 'status', ARGV[2])
return 1
