-- CanteenCard schema + seed. Loaded by postgres on first start
-- (docker-entrypoint-initdb.d). Runs only when the data volume is empty.

DROP TABLE IF EXISTS transactions, users CASCADE;

CREATE TABLE users (
    id       SERIAL PRIMARY KEY,
    username TEXT UNIQUE NOT NULL,
    password TEXT NOT NULL,
    role     TEXT NOT NULL,                 -- 'student' | 'cashier' | 'admin'
    balance  NUMERIC(8,2) NOT NULL DEFAULT 0
);

CREATE TABLE transactions (
    id         SERIAL PRIMARY KEY,
    kind       TEXT NOT NULL,               -- 'transfer' | 'topup'
    from_id    INTEGER REFERENCES users(id) ON DELETE CASCADE,
    to_id      INTEGER REFERENCES users(id) ON DELETE CASCADE,
    amount     NUMERIC(8,2) NOT NULL,
    message    TEXT,
    created_at TIMESTAMP NOT NULL DEFAULT now()
);

-- Existing fixture passwords are wrapped with scrypt until their next login.
-- admin (id 1), cashiers (ids 2..3)
INSERT INTO users (username,password,role,balance) VALUES ('admin','md5-wrapped:scrypt:32768:8:1$ka8sfnrVxncZtMCY$61bcb751e322eeb06d473f0bae3008c2b3533005e9a2500823f44da67349135ee33884ce348fe3011b63edae119f69e46a263e6184601c63bdf99675f8ed7dd2','admin',0);
INSERT INTO users (username,password,role,balance) VALUES ('cashier.wu','md5-wrapped:scrypt:32768:8:1$vwcZRpiKDru7hpfP$edd0acffc7ba6d1de7c8bb492ed1ba275fca27bb92e4f871a8bca993edb39ab97b1002d90b6ccae4b4cd0d39792c5e63a70a75dc945294de0dc2fd2b6d3d570a','cashier',0);
INSERT INTO users (username,password,role,balance) VALUES ('cashier.diaz','md5-wrapped:scrypt:32768:8:1$XdLWtyPJPK23C8m4$76cb77673b5736f13e7268846f4fae32f078289d41b949f0bbfa2e922008cdcff399362d58d027ac9cc362bcb89a6cfb1cdf20440eb3440edf5bdb39d70dce9c','cashier',0);

-- students (ids 4..15)
INSERT INTO users (username,password,role,balance) VALUES ('alice','scrypt:32768:8:1$9DUHyETLMjTnAzuB$cb617edea4f231b0eff4f44ff4287c0968835b3c101c906b7333ae500eb488891cb71a76d703d9c54a7c08ffc3695073ccf99a55233ce52c10c57ee18dece81c','student',20.00);
INSERT INTO users (username,password,role,balance) VALUES ('bob','md5-wrapped:scrypt:32768:8:1$h7MoJnt5xhh3GU9M$25649c53ff87be6a1c78f11511b99fe512208ed2b547bf6559c7cf860cfb0a580fb47489b8672e6f137de93690bf128639837b69a9ee6bf8e12bdaeb260eb997','student',12.50);
INSERT INTO users (username,password,role,balance) VALUES ('carol','md5-wrapped:scrypt:32768:8:1$a9RJSegiLdyCQpLp$5aefa6c4642f977f22165b9e3e73538805cb89cf5f7aa54dc0fe53ce04d47a5e421afce6222678b1e818ccf0c68fe2b49206a35f03398ca61f8a61d20a79bac2','student',31.00);
INSERT INTO users (username,password,role,balance) VALUES ('dave','md5-wrapped:scrypt:32768:8:1$SGRBpinhTUuBPjVh$6f3e1f8806cdb394777449989f24f0b1a0956345a96e56b8b406de357d164e80e956e0efe41843b31454d64bcf8e34badcf8990f63eaf6eb4ff810387950b1a7','student',8.20);
INSERT INTO users (username,password,role,balance) VALUES ('eve','md5-wrapped:scrypt:32768:8:1$OTpfPQlAiWCt7Hv7$d340343d37a89cde001aa93fe4c2203d3aa5a68e64bb3afef8eb897ce0af6e499e2ef81ddcd4427e3a67a2063edac57d25d6a36c2604924bdd122ceb2afa0aeb','student',45.00);
INSERT INTO users (username,password,role,balance) VALUES ('frank','md5-wrapped:scrypt:32768:8:1$CyKutFsZHW0cCMMN$c9969c3d1df7af6e169faaf47a7b098257ab12e166436c0d6619a1357cf1c4a35dd8adc1250fca40cd509fd4d98f097ca4bff0a1cfea8e94ef10da3ac4d475df','student',3.80);
INSERT INTO users (username,password,role,balance) VALUES ('grace','md5-wrapped:scrypt:32768:8:1$4OzsNJToymO6XHR0$e6ac8bdc39fd6294c98a435815e2fc68d43be2c5145f9ae43cf016edbbff646a0e41f361c851981f21f88dd31b01939e42c0badf3ad682ba539bb5cbd142783c','student',17.40);
INSERT INTO users (username,password,role,balance) VALUES ('heidi','md5-wrapped:scrypt:32768:8:1$Eb4T9QWXpnNs2O5u$a876cb5d0f208db2e7c86a2a9ae6651685bd7abb4bb494fb707eea6ed80add72213a4ab84a3e9003cf5f259e5895cc6c1396d1f291a90e56c637979b5099cf34','student',22.00);
INSERT INTO users (username,password,role,balance) VALUES ('ivan','md5-wrapped:scrypt:32768:8:1$zzUT6ZQNciUykKn1$6138547572aaac062194c657b5c54ebdb652fbb3026be96c0b09fcc6fe554f93b38ab0ec7527069364876217872a247465a89c806039d19be237d0482918f516','student',9.90);
INSERT INTO users (username,password,role,balance) VALUES ('judy','md5-wrapped:scrypt:32768:8:1$G5HWLlnyhqGD3KSp$cc89f0797375f2ac2172a7d282a35c90e39c2e3c95d3f88e3d4cdd6306079277d6abb0d2cdfbf5c47119acef0dcf6d01f8353fdbbda685cc747e6d0f5e02add7','student',60.00);
INSERT INTO users (username,password,role,balance) VALUES ('mallory','md5-wrapped:scrypt:32768:8:1$DKt2CzWwfFZ2qY1S$d387a3d7f19b29fdc3cc303589a66b26313643f1579396f989e7a84e61713a97841208de06ee66054b696eed875e5096311947058c1e97d8e0774bb44051eb26','student',14.30);
INSERT INTO users (username,password,role,balance) VALUES ('niaj','md5-wrapped:scrypt:32768:8:1$3XuIyByfSRkYjhzS$229e2159af126cdf5cba6847069b05a29185a1acd6286bd1dae4f1fc26ba684f85cabd95caa8acbab2ecbe9d84850d953c75a9c3620369a907b7e24d3b4a0157','student',27.75);

-- transactions (ids 1..25)
INSERT INTO transactions (kind,from_id,to_id,amount,message,created_at) VALUES ('transfer',5,6,4.50,'Thanks for lunch!',TIMESTAMP '2026-11-02 12:00:00' + INTERVAL '1 days');
INSERT INTO transactions (kind,from_id,to_id,amount,message,created_at) VALUES ('topup',2,7,20.00,'Top-up at the desk',TIMESTAMP '2026-11-02 12:00:00' + INTERVAL '2 days');
INSERT INTO transactions (kind,from_id,to_id,amount,message,created_at) VALUES ('transfer',4,5,3.00,'Coffee',TIMESTAMP '2026-11-02 12:00:00' + INTERVAL '3 days');
INSERT INTO transactions (kind,from_id,to_id,amount,message,created_at) VALUES ('topup',3,8,15.00,'Top-up at the desk',TIMESTAMP '2026-11-02 12:00:00' + INTERVAL '4 days');
INSERT INTO transactions (kind,from_id,to_id,amount,message,created_at) VALUES ('transfer',9,10,6.20,'Pizza share',TIMESTAMP '2026-11-02 12:00:00' + INTERVAL '5 days');
INSERT INTO transactions (kind,from_id,to_id,amount,message,created_at) VALUES ('transfer',11,12,2.50,'Bubble tea',TIMESTAMP '2026-11-02 12:00:00' + INTERVAL '6 days');
INSERT INTO transactions (kind,from_id,to_id,amount,message,created_at) VALUES ('topup',2,13,30.00,'Top-up at the desk',TIMESTAMP '2026-11-02 12:00:00' + INTERVAL '7 days');
INSERT INTO transactions (kind,from_id,to_id,amount,message,created_at) VALUES ('transfer',14,15,5.00,'Sorry I was late',TIMESTAMP '2026-11-02 12:00:00' + INTERVAL '8 days');
INSERT INTO transactions (kind,from_id,to_id,amount,message,created_at) VALUES ('transfer',6,4,7.50,'Noodles on Tuesday',TIMESTAMP '2026-11-02 12:00:00' + INTERVAL '9 days');
INSERT INTO transactions (kind,from_id,to_id,amount,message,created_at) VALUES ('transfer',7,8,1.80,'Vending machine',TIMESTAMP '2026-11-02 12:00:00' + INTERVAL '10 days');
INSERT INTO transactions (kind,from_id,to_id,amount,message,created_at) VALUES ('topup',3,5,10.00,'Top-up at the desk',TIMESTAMP '2026-11-02 12:00:00' + INTERVAL '11 days');
INSERT INTO transactions (kind,from_id,to_id,amount,message,created_at) VALUES ('transfer',10,11,9.00,'Birthday cake, my part',TIMESTAMP '2026-11-02 12:00:00' + INTERVAL '12 days');
INSERT INTO transactions (kind,from_id,to_id,amount,message,created_at) VALUES ('transfer',12,13,4.00,'Dumplings',TIMESTAMP '2026-11-02 12:00:00' + INTERVAL '13 days');
INSERT INTO transactions (kind,from_id,to_id,amount,message,created_at) VALUES ('topup',2,9,5.00,'Top-up at the desk',TIMESTAMP '2026-11-02 12:00:00' + INTERVAL '14 days');
INSERT INTO transactions (kind,from_id,to_id,amount,message,created_at) VALUES ('transfer',13,14,12.00,'Group dinner',TIMESTAMP '2026-11-02 12:00:00' + INTERVAL '15 days');
INSERT INTO transactions (kind,from_id,to_id,amount,message,created_at) VALUES ('transfer',15,6,3.30,'Sandwich',TIMESTAMP '2026-11-02 12:00:00' + INTERVAL '16 days');
INSERT INTO transactions (kind,from_id,to_id,amount,message,created_at) VALUES ('topup',3,10,25.00,'Top-up at the desk',TIMESTAMP '2026-11-02 12:00:00' + INTERVAL '17 days');
INSERT INTO transactions (kind,from_id,to_id,amount,message,created_at) VALUES ('transfer',8,9,2.00,'You forgot your card again',TIMESTAMP '2026-11-02 12:00:00' + INTERVAL '18 days');
INSERT INTO transactions (kind,from_id,to_id,amount,message,created_at) VALUES ('transfer',5,7,6.50,'Hot pot',TIMESTAMP '2026-11-02 12:00:00' + INTERVAL '19 days');
INSERT INTO transactions (kind,from_id,to_id,amount,message,created_at) VALUES ('topup',2,15,20.00,'Top-up at the desk',TIMESTAMP '2026-11-02 12:00:00' + INTERVAL '20 days');
INSERT INTO transactions (kind,from_id,to_id,amount,message,created_at) VALUES ('transfer',11,5,1.50,'Tea',TIMESTAMP '2026-11-02 12:00:00' + INTERVAL '21 days');
INSERT INTO transactions (kind,from_id,to_id,amount,message,created_at) VALUES ('transfer',6,10,8.00,'Salad and dessert',TIMESTAMP '2026-11-02 12:00:00' + INTERVAL '22 days');
INSERT INTO transactions (kind,from_id,to_id,amount,message,created_at) VALUES ('topup',3,12,10.00,'Top-up at the desk',TIMESTAMP '2026-11-02 12:00:00' + INTERVAL '23 days');
INSERT INTO transactions (kind,from_id,to_id,amount,message,created_at) VALUES ('transfer',14,13,4.20,'Thanks for yesterday',TIMESTAMP '2026-11-02 12:00:00' + INTERVAL '24 days');
INSERT INTO transactions (kind,from_id,to_id,amount,message,created_at) VALUES ('transfer',9,11,3.00,'Breakfast',TIMESTAMP '2026-11-02 12:00:00' + INTERVAL '25 days');
