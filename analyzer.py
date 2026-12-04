import re
from datetime import datetime


ip_counts = {}
count = 0
counts = 0
failed_logins = {}
successful_logins = {}
login = 0

#SECURITY SUMMARY TOTAL LOGINS,TOTAL FAILED AND TOTAL SUCCESSFUL

print("-------- Here the infromation about the total logins,total failed attempts and total successful attempts ------")

with open("security.log","r") as file:
    for line in file:
        if "Login failed" in line or "Login successful" in line:
            login += 1

        if "Login failed" in line:
            count += 1
            ip = re.search(r"\d+\.\d+\.\d+\.\d+",line)
            if ip:
                address = ip.group()
                failed_logins[address] = failed_logins.get(address,0) + 1
        elif "Login successful" in line:
            counts += 1
            ip = re.search(r"\d+\.\d+\.\d+\.\d+",line)

            if ip:
                address = ip.group()
                successful_logins[address] = successful_logins.get(address,0) + 1

print("\nTotal login attempts:",login)
print("\nTotal failed logins:", count)
print("\nTotal successfull logins:", counts)

#FAILED LOGIN DETAILS

print("\n ---- Here the infromation about no.of failed and successful logins with IP -----")
print("\n failed logins per IP:", failed_logins)
print("\n successful logins per IP:", successful_logins)

for address,attempts in failed_logins.items():
    print("\n", address,":", attempts )

print("\ntotal failed attempts:",count)


for address,attempt in successful_logins.items():
    print("\n", address ,":",attempt )

print("\ntotal successful attempts:",counts)

print("\n -- SECURITY REPORT ----Suspicious IP address:")

for ip, attempts in failed_logins.items():
    if attempts >= 5:
        severity = "CRITICAL"
        status = "Suspicious activity detected! "
    elif attempts >= 3:
        severity = "WARNING"
        status =" Multiple failed login attempts! "
    else:
        severity = "SAFE"
        status =" Low failed login activity! "

    print(f"\n[{severity}] IP:{ip}" )
    print(f"\nFailed attempts: {attempts}")
    print(f"\nSTATUS: {status}")



all_ips = set(failed_logins) | set(successful_logins)


with open("security_report.txt","w") as report:
    for address in sorted(all_ips):
        failed_count = failed_logins.get(address,0)
        successful_count = successful_logins.get(address,0)

        total_attempts = failed_count + successful_count

        print(f"\nIP Address : {address}")
        print(f"\nFailed logins : {failed_count}")
        print(f"\nSuccessful logins: {successful_count}")
        print(f"\nTotal attempts: {total_attempts}")


        if failed_count >= 5 and successful_count >= 5:
            print("\nHIGH LOGIN ACTIVITY")
            report.write("HIGH LOGIN ACTIVITY\n")
            severity = "CRITICAL"
        elif failed_count >= 5:
            severity = "CRITICAL"
        elif failed_count >= 3:
            severity = "WARNING"
        else:
            severity = "SAFE"

        print(f"\nSecurity status :{severity}\n\n")

        report.write(f"IP Address: {address}\n")
        report.write(f"Failed logins: {failed_count}\n")
        report.write(f"Successful logins: {successful_count}\n")
        report.write(f"Total attempts: {total_attempts}\n")
        report.write(f"Security status: {severity}\n\n")
    report.write(f"report generated at:{datetime.now()}\n")

print("\n Security report saved successfully")


