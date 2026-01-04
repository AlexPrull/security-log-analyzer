from detections.ip_brute_force import detect_ip_brute_force
from detections.user_brute_force import detect_user_brute_force
from detections.password_spraying import detect_password_spraying
from detections.login_after_failure import detect_success_after_failures

def run_detections():
    all_detections = []
    
    all_detections.extend(detect_ip_brute_force())
    all_detections.extend(detect_user_brute_force())
    all_detections.extend(detect_password_spraying())
    all_detections.extend(detect_success_after_failures())

    return all_detections