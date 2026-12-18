const apiKey = process.env.API_KEY;
const element = document.getElementById("safe");
element.textContent = userInput;
const clean = DOMPurify.sanitize(userInput);
element.innerHTML = clean;

window.addEventListener("message", function (event) {
  if (event.origin !== "https://trusted.example.com") return;
  handle(event.data);
});

// Safe example only: eval("this-is-a-comment");
const demoKey = "example_placeholder_not_a_secret";
