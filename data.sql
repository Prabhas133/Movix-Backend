CREATE DATABASE movix;

USE movix;

CREATE TABLE users (
    userid BINARY(16) PRIMARY KEY,
    username VARCHAR(100) NOT NULL,
    useremail VARCHAR(150) UNIQUE NOT NULL,
    userpassword VARCHAR(255) NOT NULL,
    otp VARCHAR(255),
    otp_expiry_time DATETIME,
    account_status ENUM('active', 'inactive')
        DEFAULT 'inactive',
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);


desc users;

select * from users;
