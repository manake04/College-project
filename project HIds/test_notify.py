import asyncio
try:
    from winsdk.windows.ui.notifications import ToastNotificationManager, ToastNotification, ToastTemplateType
    from winsdk.windows.data.xml.dom import XmlDocument
    print("Winsdk imported successfully.")
except ImportError as e:
    print(f"Import failed: {e}")
    exit(1)

def show_toast():
    try:
        app_id = "MyCompany.MyProduct.MyHIDSApp"
        notifier = ToastNotificationManager.create_toast_notifier(app_id)
        toast_xml = ToastNotificationManager.get_template_content(ToastTemplateType.TOAST_TEXT01)
        text_nodes = toast_xml.get_elements_by_tag_name("text")
        text_nodes.item(0).append_child(toast_xml.create_text_node("Test Notification from Python"))
        
        toast = ToastNotification(toast_xml)
        notifier.show(toast)
        print("Notification sent.")
    except Exception as e:
        print(f"Failed to send notification: {e}")

if __name__ == "__main__":
    show_toast()
