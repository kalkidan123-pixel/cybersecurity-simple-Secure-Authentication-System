import security_system as ss

def main():
    print("Welcome to Secure Authentication System")
    while True:
        print("\n1. Register\n2. Login\n3. View Logs (Admin Only)\n4. Exit")
        choice = input("Select option: ")
        if choice == '1':
            username = input("Username: ")
            password = input("Password: ")
            role = input("Role (Admin/User): ")
            ss.register_user(username, password, role)
        elif choice == '2':
            username = input("Username: ")
            password = input("Password: ")
            success, role = ss.authenticate_user(username, password)
            if success:
                ss.access_control(username, role)
        elif choice == '3':
            username = input("Admin username: ")
            password = input("Password: ")
            success, role = ss.authenticate_user(username, password)
            if success and role == "Admin":
                ss.view_logs()
            else:
                print("Unauthorized.")
        elif choice == '4':
            print("Goodbye!")
            break
        else:
            print("Invalid choice.")

if __name__ == "__main__":
    main()