CREATE DATABASE movix;

USE movix;

# Admin details 

CREATE TABLE admindata (
    adminid BINARY(16) PRIMARY KEY,
    admin_username VARCHAR(100) NOT NULL,
    admin_useremail VARCHAR(150) UNIQUE NOT NULL,
    admin_userpassword VARCHAR(255) NOT NULL,
    otp VARCHAR(255),
    otp_expiry_time DATETIME,
    account_status ENUM('active', 'inactive') DEFAULT 'inactive',
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
); 
#Admin requirements tables
CREATE TABLE movies (
    movie_id INT AUTO_INCREMENT PRIMARY KEY,
    movie_title VARCHAR(200) NOT NULL,
    description TEXT,
    genre VARCHAR(100),
    language VARCHAR(50),
    duration INT,
    release_date DATE,
    poster VARCHAR(255),
    status ENUM('now_showing','upcoming','inactive') DEFAULT 'upcoming',
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

select * from movies;
update movies set rating = "9.5" where movie_id = 3;

CREATE TABLE theatres (
    theatre_id INT AUTO_INCREMENT PRIMARY KEY,
    theatre_name VARCHAR(150) NOT NULL,
    theatre_address VARCHAR(255) NOT NULL
);

CREATE TABLE screens (
    screen_id INT AUTO_INCREMENT PRIMARY KEY,
    theatre_id INT NOT NULL,
    screen_name VARCHAR(100) NOT NULL,
    total_seats INT NOT NULL,
    FOREIGN KEY (theatre_id) REFERENCES theatres(theatre_id)
);

CREATE TABLE shows (
    show_id INT AUTO_INCREMENT PRIMARY KEY,
    movie_id INT NOT NULL,
    theatre_id INT NOT NULL,
    screen_id INT NOT NULL,
    show_date DATE NOT NULL,
    show_time TIME NOT NULL,
    ticket_price DECIMAL(10,2) NOT NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,

    FOREIGN KEY (movie_id)
        REFERENCES movies(movie_id),

    FOREIGN KEY (theatre_id)
        REFERENCES theatres(theatre_id),

    FOREIGN KEY (screen_id)
        REFERENCES screens(screen_id)
);

desc theatres;
Select * from Shows;
desc screens;
DESC movies;
DESC theatres;
DESC screens;


#User details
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

select * from users;
delete from users where useremail = "prabhasd2004@gmail.com";

#user requirements tables
CREATE TABLE user_movie_selection (
    selection_id INT AUTO_INCREMENT PRIMARY KEY,
    userid BINARY(16) NOT NULL,
    movie_id INT NOT NULL,
    selection_type ENUM('favourite','selected') DEFAULT 'selected',
    selected_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (movie_id) REFERENCES movies(movie_id),
    UNIQUE (userid, movie_id, selection_type)
);


CREATE TABLE booking_seats (
    booking_seat_id INT AUTO_INCREMENT PRIMARY KEY,
    booking_id INT NOT NULL,
    show_id INT NOT NULL,
    seat_number VARCHAR(10) NOT NULL,
    seat_price DECIMAL(10,2) NOT NULL,
    seat_status ENUM('booked','cancelled') DEFAULT 'booked',
    FOREIGN KEY (booking_id) REFERENCES bookings(booking_id),
    FOREIGN KEY (show_id) REFERENCES movie_shows(show_id),
    UNIQUE (show_id, seat_number)
);


#Combined details of the user + admin tables
CREATE TABLE movie_shows (
    show_id INT AUTO_INCREMENT PRIMARY KEY,
    movie_id INT NOT NULL,
    screen_id INT NOT NULL,
    show_date DATE NOT NULL,
    show_time TIME NOT NULL,
    ticket_price DECIMAL(10,2) NOT NULL,
    show_status ENUM('active','cancelled') DEFAULT 'active',
    FOREIGN KEY (movie_id) REFERENCES movies(movie_id),
    FOREIGN KEY (screen_id) REFERENCES screens(screen_id),
    UNIQUE (screen_id, show_date, show_time)
);
SELECT *
FROM movie_shows
WHERE movie_id = 3;

SELECT * FROM movies;
SELECT * FROM theatres;
SELECT * FROM screens;
SELECT
    ms.*,
    t.theatre_name,
    s.screen_name
FROM movie_shows ms
JOIN screens s ON ms.screen_id = s.screen_id
JOIN theatres t ON s.theatre_id = t.theatre_id;

CREATE TABLE bookings (
    booking_id INT AUTO_INCREMENT PRIMARY KEY,
    userid BINARY(16) NOT NULL,
    show_id INT NOT NULL,
    total_seats INT NOT NULL,
    total_amount DECIMAL(10,2) NOT NULL,
    booking_status ENUM('pending','confirmed','cancelled') DEFAULT 'pending',
    booked_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (show_id) REFERENCES movie_shows(show_id)
);

CREATE TABLE show_seats (
    seat_id INT AUTO_INCREMENT PRIMARY KEY,
    show_id INT NOT NULL,
    seat_number VARCHAR(10) NOT NULL,
    seat_status ENUM('available','booked') DEFAULT 'available',
    UNIQUE KEY unique_show_seat (show_id, seat_number),
    FOREIGN KEY (show_id)
        REFERENCES movie_shows(show_id)
);

CREATE TABLE payment_history (
    payment_history_id INT AUTO_INCREMENT PRIMARY KEY,
    booking_id INT NOT NULL,
    userid BINARY(16) NOT NULL,

    razorpay_order_id VARCHAR(100) NOT NULL,
    razorpay_payment_id VARCHAR(100) NOT NULL UNIQUE,

    payment_amount DECIMAL(10,2) NOT NULL,
    currency VARCHAR(10) DEFAULT 'INR',
    payment_method VARCHAR(50),

    payment_status ENUM(
        'captured',
        'failed',
        'refunded',
        'authorized'
    ) DEFAULT 'captured',

    payment_date TIMESTAMP DEFAULT CURRENT_TIMESTAMP,

    FOREIGN KEY (booking_id)
        REFERENCES bookings(booking_id),

    FOREIGN KEY (userid)
        REFERENCES users(userid)
);
