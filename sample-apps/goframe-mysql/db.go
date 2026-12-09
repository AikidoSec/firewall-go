package main

import (
	"context"
	"database/sql"
	"fmt"
	"log"
	"os"
	"time"

	_ "github.com/go-sql-driver/mysql"
)

// Pet represents a pet entity
type Pet struct {
	ID    int    `json:"pet_id"`
	Name  string `json:"pet_name"`
	Owner string `json:"owner"`
}

// DatabaseHelper provides methods to interact with the database
type DatabaseHelper struct {
	db *sql.DB
}

// NewDatabaseHelper creates a new DatabaseHelper
func NewDatabaseHelper() *DatabaseHelper {
	db := connectToDb()
	return &DatabaseHelper{db: db}
}

// GetAllPets retrieves all pets from the database
func (dh *DatabaseHelper) GetAllPets(ctx context.Context) ([]Pet, error) {
	rows, err := dh.db.QueryContext(ctx, "SELECT pet_id, pet_name, owner FROM pets")
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()

	pets := []Pet{}
	for rows.Next() {
		var pet Pet
		if err := rows.Scan(&pet.ID, &pet.Name, &pet.Owner); err != nil {
			return nil, err
		}
		pets = append(pets, pet)
	}
	return pets, rows.Err()
}

// CreatePetByName inserts a new pet into the database
func (dh *DatabaseHelper) CreatePetByName(ctx context.Context, petName string) (int64, error) {
	// Intentionally vulnerable to SQL injection
	sqlStatement := "INSERT INTO pets (pet_name, owner) VALUES ('" + petName + "', 'Aikido Security')" // #nosec G202 - intentional SQL injection vulnerability, sample app only
	result, err := dh.db.ExecContext(ctx, sqlStatement)
	if err != nil {
		return 0, err // Return 0 and the error if something goes wrong
	}
	return result.LastInsertId() // Return the petID and nil error if successful
}

// Close closes the database connection
func (dh *DatabaseHelper) Close() error {
	return dh.db.Close()
}

func connectToDb() *sql.DB {
	// Connect to MySQL
	mysqlPort := os.Getenv("MYSQL_PORT")
	if mysqlPort == "" {
		mysqlPort = "3306"
	}
	connStr := fmt.Sprintf("user:password@tcp(localhost:%s)/db", mysqlPort)
	for range 30 {
		db, err := sql.Open("mysql", connStr)
		if err == nil {
			if err = db.Ping(); err == nil {
				return db
			}
			_ = db.Close()
		}
		log.Println("Waiting for database...", err)
		time.Sleep(2 * time.Second)
	}
	log.Fatal("Could not connect to database after 30 attempts")
	return nil
}
