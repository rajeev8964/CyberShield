from .models import ClientFeedback, EmployeeTask, Enquiry


def admin_navigation(request):
    if (
        not request.path.startswith("/admin/dashboard/")
        or not request.user.is_authenticated
        or not request.user.is_staff
    ):
        return {}

    nav_counts = {}
    user = request.user
    if user.has_perm("business.view_enquiry"):
        requests = Enquiry.objects.filter(status=Enquiry.Status.NEW).count()
        enquiries = Enquiry.objects.filter(
            status=Enquiry.Status.NEW,
            request_type=Enquiry.RequestType.GENERAL,
        ).count()
        if requests:
            nav_counts["requests"] = requests
        if enquiries:
            nav_counts["enquiries"] = enquiries
    if user.has_perm("business.view_clientfeedback"):
        feedback = ClientFeedback.objects.filter(
            status=ClientFeedback.Status.PENDING
        ).count()
        if feedback:
            nav_counts["feedback"] = feedback
    if user.has_perm("business.view_employeetask"):
        tasks = EmployeeTask.objects.exclude(status=EmployeeTask.Status.DONE).count()
        if tasks:
            nav_counts["tasks"] = tasks

    return {"nav_counts": nav_counts, "notifications_available": True}
