const filterButtons = document.querySelectorAll(".filter-btn");
const productCards = document.querySelectorAll(".product-card");

filterButtons.forEach((button) => {
  button.addEventListener("click", () => {
    filterButtons.forEach((btn) => btn.classList.remove("active"));
    button.classList.add("active");

    const selectedBrand = button.getAttribute("data-brand");

    productCards.forEach((card) => {
      const productBrand = card.getAttribute("data-brand");

      if (selectedBrand === "all" || selectedBrand === productBrand) {
        card.style.display = "block";
      } else {
        card.style.display = "none";
      }
    });
  });
});

function orderNow() {
  const isLoggedIn = localStorage.getItem("sneakerHouseUser");

  if (!isLoggedIn) {
    alert("Please sign up or login before placing an order.");
    window.location.href = "signup.html";
    return;
  }

  window.location.href = "order.html";
}