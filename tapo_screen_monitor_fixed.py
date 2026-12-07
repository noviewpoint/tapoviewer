"""
Tapo screen motion monitor
- Captures the Windows desktop (or VM display) using MSS.
- Lets you select only the Tapo live-video area.
- Detects overall camera movement (pan/tilt/rotation) and movement within the scene.
- Saves event images and a CSV log in ./tapo_motion_events.

Install:
    py -m pip install opencv-python mss numpy

Run:
    py tapo_screen_monitor_fixed.py

Keys in the monitoring window:
    q or ESC = quit
    p        = pause/resume
    r        = select the video area again
"""

import csv
import math
import os
import time
from datetime import datetime

import cv2
import mss
import numpy as np


# --------------------------- Settings ---------------------------------

CAPTURE_INTERVAL_SECONDS = 0.35
ANALYSIS_WIDTH = 960

# Normal sensitivity. Lower values are more sensitive; higher values
# reduce false alarms.
MOTION_PIXEL_THRESHOLD = 22
MIN_MOTION_CONTOUR_AREA = 450
MIN_MOTION_PIXELS = 700
CAMERA_MIN_INLIERS = 12
CAMERA_MIN_MATCHES = 16
EVENT_COOLDOWN_SECONDS = 2.0

OUTPUT_DIR = "tapo_motion_events"
CSV_FILE = "events.csv"

# ----------------------------------------------------------------------


def timestamp():
    return datetime.now().strftime("%Y-%m-%d_%H-%M-%S")


def safe_destroy_window(name):
    """Close an OpenCV window without crashing if it is already closed."""
    try:
        cv2.destroyWindow(name)
    except cv2.error:
        pass


def grab_desktop(sct):
    """Capture the full virtual desktop, including multiple monitors."""
    monitor = sct.monitors[0]
    shot = np.asarray(sct.grab(monitor))
    return cv2.cvtColor(shot, cv2.COLOR_BGRA2BGR), monitor


def select_video_region(sct):
    """Select the live-video rectangle from a screenshot of the desktop."""
    desktop, monitor = grab_desktop(sct)
    win = "Select Tapo live-video area"
    cv2.namedWindow(win, cv2.WINDOW_NORMAL)
    cv2.resizeWindow(win, min(desktop.shape[1], 1400), min(desktop.shape[0], 900))

    print("\nSelect the live camera VIDEO area only, then press ENTER.")
    print("Avoid the app buttons, status bar and emulator borders.")
    print("Press C to cancel the selection.")

    try:
        roi = cv2.selectROI(win, desktop, showCrosshair=True, fromCenter=False)
    finally:
        # selectROI may close its own window on some OpenCV versions.
        safe_destroy_window(win)

    x, y, w, h = [int(v) for v in roi]
    if w < 40 or h < 40:
        raise RuntimeError("No valid video area selected. Run the script again and select the video.")

    # MSS monitor origin can be negative with monitors arranged left/up.
    region = {
        "left": int(monitor["left"] + x),
        "top": int(monitor["top"] + y),
        "width": w,
        "height": h,
    }
    print(f"Selected video area: {w} x {h} pixels")
    return region


def capture_region(sct, region):
    shot = np.asarray(sct.grab(region))
    return cv2.cvtColor(shot, cv2.COLOR_BGRA2BGR)


def resize_for_analysis(frame):
    h, w = frame.shape[:2]
    if w > ANALYSIS_WIDTH:
        new_h = max(1, int(h * ANALYSIS_WIDTH / w))
        frame = cv2.resize(frame, (ANALYSIS_WIDTH, new_h), interpolation=cv2.INTER_AREA)
    return frame


def estimate_camera_transform(prev_gray, curr_gray, orb, matcher):
    """
    Estimate global scene/camera movement with ORB feature matching.
    Returns (homography, camera_moved, diagnostic_text).
    """
    kp1, des1 = orb.detectAndCompute(prev_gray, None)
    kp2, des2 = orb.detectAndCompute(curr_gray, None)

    if des1 is None or des2 is None or len(kp1) < CAMERA_MIN_MATCHES or len(kp2) < CAMERA_MIN_MATCHES:
        return None, False, "camera: insufficient features"

    pairs = matcher.knnMatch(des1, des2, k=2)
    good = []
    for pair in pairs:
        if len(pair) == 2:
            a, b = pair
            if a.distance < 0.72 * b.distance:
                good.append(a)

    if len(good) < CAMERA_MIN_MATCHES:
        return None, False, "camera: insufficient matches"

    p1 = np.float32([kp1[m.queryIdx].pt for m in good]).reshape(-1, 1, 2)
    p2 = np.float32([kp2[m.trainIdx].pt for m in good]).reshape(-1, 1, 2)

    H, inlier_mask = cv2.findHomography(p1, p2, cv2.RANSAC, 4.0)
    if H is None or inlier_mask is None:
        return None, False, "camera: transform unavailable"

    inliers = int(inlier_mask.sum())
    if inliers < CAMERA_MIN_INLIERS:
        return None, False, f"camera: weak estimate ({inliers} inliers)"

    height, width = prev_gray.shape[:2]
    center = np.array([[[width / 2.0, height / 2.0]]], dtype=np.float32)
    moved_center = cv2.perspectiveTransform(center, H)[0, 0]
    dx = float(moved_center[0] - width / 2.0)
    dy = float(moved_center[1] - height / 2.0)

    # Approximate rotation and scale from the affine portion of the homography.
    a, b = float(H[0, 0]), float(H[1, 0])
    rotation_deg = math.degrees(math.atan2(b, a))
    scale = math.sqrt(max(1e-8, abs(float(np.linalg.det(H[:2, :2])))))

    moved = (
        abs(dx) > 2.0
        or abs(dy) > 2.0
        or abs(rotation_deg) > 0.25
        or abs(scale - 1.0) > 0.004
    )
    detail = f"camera: {'MOVEMENT' if moved else 'steady'} | dx={dx:.1f}, dy={dy:.1f}, rot={rotation_deg:.2f}°, inliers={inliers}"
    return H, moved, detail


def detect_local_motion(prev_gray, curr_gray, H):
    """Compensate for global camera movement, then detect residual motion."""
    height, width = curr_gray.shape[:2]

    if H is not None:
        aligned_prev = cv2.warpPerspective(
            prev_gray, H, (width, height),
            flags=cv2.INTER_LINEAR,
            borderMode=cv2.BORDER_REPLICATE,
        )
    else:
        aligned_prev = prev_gray

    diff = cv2.absdiff(aligned_prev, curr_gray)
    diff = cv2.GaussianBlur(diff, (5, 5), 0)
    _, mask = cv2.threshold(diff, MOTION_PIXEL_THRESHOLD, 255, cv2.THRESH_BINARY)

    kernel = np.ones((3, 3), np.uint8)
    mask = cv2.morphologyEx(mask, cv2.MORPH_OPEN, kernel, iterations=1)
    mask = cv2.dilate(mask, kernel, iterations=2)

    contours, _ = cv2.findContours(mask, cv2.RETR_EXTERNAL, cv2.CHAIN_APPROX_SIMPLE)
    boxes = []
    total_area = 0
    for contour in contours:
        area = cv2.contourArea(contour)
        if area >= MIN_MOTION_CONTOUR_AREA:
            x, y, w, h = cv2.boundingRect(contour)
            boxes.append((x, y, w, h))
            total_area += int(area)

    changed_pixels = int(cv2.countNonZero(mask))
    has_motion = (
        changed_pixels >= MIN_MOTION_PIXELS
        and (len(boxes) > 0 or changed_pixels >= MIN_MOTION_PIXELS * 2)
    )
    return has_motion, boxes, mask, changed_pixels


def ensure_output():
    os.makedirs(OUTPUT_DIR, exist_ok=True)
    path = os.path.join(OUTPUT_DIR, CSV_FILE)
    new_file = not os.path.exists(path)
    f = open(path, "a", newline="", encoding="utf-8")
    writer = csv.writer(f)
    if new_file:
        writer.writerow(["timestamp", "event_type", "changed_pixels", "image_file"])
        f.flush()
    return f, writer


def save_event(frame, writer, event_type, changed_pixels):
    stamp = timestamp()
    filename = f"{stamp}_{event_type.lower().replace(' ', '_')}.jpg"
    path = os.path.join(OUTPUT_DIR, filename)
    cv2.imwrite(path, frame)
    writer.writerow([stamp, event_type, changed_pixels, filename])
    return filename


def main():
    print("Tapo screen motion monitor")
    print("Keep the Tapo live video visible on the desktop while monitoring.")
    print("Starting screen capture...")

    cv2.setUseOptimized(True)
    orb = cv2.ORB_create(nfeatures=1800, scaleFactor=1.2, nlevels=8)
    matcher = cv2.BFMatcher(cv2.NORM_HAMMING)

    with mss.MSS() as sct:
        region = select_video_region(sct)
        log_file, writer = ensure_output()
        previous = None
        last_event_time = 0.0
        paused = False

        print(f"\nMonitoring started. Events will be saved in: {os.path.abspath(OUTPUT_DIR)}")
        print("Press Q to quit, P to pause/resume, or R to reselect the video area.")

        try:
            while True:
                loop_start = time.time()

                if not paused:
                    frame = resize_for_analysis(capture_region(sct, region))
                    gray = cv2.cvtColor(frame, cv2.COLOR_BGR2GRAY)
                    gray = cv2.GaussianBlur(gray, (3, 3), 0)

                    if previous is None:
                        previous = gray
                        display = frame.copy()
                        cv2.putText(display, "Calibrating...", (12, 28),
                                    cv2.FONT_HERSHEY_SIMPLEX, 0.7, (0, 220, 255), 2)
                    else:
                        H, camera_moved, camera_text = estimate_camera_transform(
                            previous, gray, orb, matcher
                        )
                        local_moved, boxes, mask, changed_pixels = detect_local_motion(
                            previous, gray, H
                        )

                        display = frame.copy()
                        event_types = []

                        if camera_moved:
                            event_types.append("Camera movement")
                            cv2.putText(display, "CAMERA MOVEMENT", (12, 30),
                                        cv2.FONT_HERSHEY_SIMPLEX, 0.8, (0, 0, 255), 2)

                        if local_moved:
                            event_types.append("Scene movement")
                            for x, y, w, h in boxes:
                                cv2.rectangle(display, (x, y), (x + w, y + h),
                                              (0, 220, 0), 2)
                            cv2.putText(display, "SCENE MOVEMENT", (12, 62),
                                        cv2.FONT_HERSHEY_SIMPLEX, 0.7, (0, 220, 0), 2)

                        cv2.putText(display, camera_text[:110], (12, display.shape[0] - 14),
                                    cv2.FONT_HERSHEY_SIMPLEX, 0.45, (255, 255, 255), 1)

                        now = time.time()
                        if event_types and now - last_event_time >= EVENT_COOLDOWN_SECONDS:
                            event_type = " + ".join(event_types)
                            filename = save_event(display, writer, event_type, changed_pixels)
                            log_file.flush()
                            print(f"[{datetime.now().strftime('%H:%M:%S')}] {event_type} - saved {filename}")
                            last_event_time = now

                        previous = gray

                    cv2.imshow("Tapo Motion Monitor", display)

                key = cv2.waitKey(1) & 0xFF
                if key in (ord("q"), 27):
                    break
                elif key == ord("p"):
                    paused = not paused
                    print("Paused." if paused else "Resumed.")
                elif key == ord("r"):
                    region = select_video_region(sct)
                    previous = None

                elapsed = time.time() - loop_start
                time.sleep(max(0.0, CAPTURE_INTERVAL_SECONDS - elapsed))

        finally:
            log_file.close()
            cv2.destroyAllWindows()


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\nStopped.")
    except Exception as exc:
        print(f"\nERROR: {exc}")
        raise
