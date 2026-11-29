// Confirmation for delete buttons
for (const form of document.querySelectorAll('.delete-form')) {
    form.addEventListener('submit', function (event) {
        if (!confirm('Delete this record?')) event.preventDefault();
    });
}

const menuButton = document.getElementById('menuButton');
if (menuButton) {
    menuButton.addEventListener('click', function () {
        document.querySelector('.sidebar').classList.toggle('open');
    });
}
