import streamlit as st
import os
import requests
from dotenv import load_dotenv
from datetime import datetime

# Load environment variables
load_dotenv()

# Weather function
def get_weather(city="Kochi"):
    try:
        api_key = os.getenv("OPENWEATHER_API_KEY")
        if not api_key:
            return {"error": "API key not found. Please check your .env file."}

        url = f"https://api.openweathermap.org/data/2.5/weather?q={city}&appid={api_key}&units=metric"
        response = requests.get(url)

        if response.status_code == 200:
            data = response.json()
            weather_info = {
                "city": data["name"],
                "temp": data["main"]["temp"],
                "feels_like": data["main"]["feels_like"],
                "humidity": data["main"]["humidity"],
                "condition": data["weather"][0]["description"].title()
            }
            return weather_info
        else:
            return {"error": f"API error: {response.status_code}"}
    except Exception as e:
        return {"error": str(e)}

# Geocoding to get latitude and longitude for a city
def geocode_city(city: str):
    try:
        api_key = os.getenv("OPENWEATHER_API_KEY")
        if not api_key:
            return {"error": "API key not found. Please check your .env file."}

        url = f"https://api.openweathermap.org/geo/1.0/direct?q={city}&limit=1&appid={api_key}"
        response = requests.get(url)

        if response.status_code == 200:
            data = response.json()
            if not data:
                return {"error": "City not found. Try a different name or add country code (e.g., Kochi,IN)."}
            lat = data[0]["lat"]
            lon = data[0]["lon"]
            resolved_name = data[0].get("name", city)
            country = data[0].get("country")
            state = data[0].get("state")
            display_name = ", ".join([p for p in [resolved_name, state, country] if p])
            return {"lat": lat, "lon": lon, "display_name": display_name}
        else:
            return {"error": f"Geocoding API error: {response.status_code}"}
    except Exception as e:
        return {"error": str(e)}

# 7-day forecast using One Call API 3.0
def get_forecast(city: str):
    try:
        api_key = os.getenv("OPENWEATHER_API_KEY")
        if not api_key:
            return {"error": "API key not found. Please check your .env file."}

        geo = geocode_city(city)
        if "error" in geo:
            return geo

        lat = geo["lat"]
        lon = geo["lon"]

        # Try One Call 3.0 first
        url_30 = (
            f"https://api.openweathermap.org/data/3.0/onecall?lat={lat}&lon={lon}"
            f"&exclude=minutely,hourly,alerts&units=metric&appid={api_key}"
        )
        response = requests.get(url_30)

        data = None
        if response.status_code == 200:
            data = response.json()
        
        # If 3.0 is not available/doesn't return daily, fall back to One Call 2.5
        if not data or not data.get("daily"):
            url_25 = (
                f"https://api.openweathermap.org/data/2.5/onecall?lat={lat}&lon={lon}"
                f"&exclude=minutely,hourly,alerts&units=metric&appid={api_key}"
            )
            response_25 = requests.get(url_25)
            if response_25.status_code == 200:
                data = response_25.json()
            else:
                # If both fail, return an error with best available message
                return {"error": f"Forecast API error: 3.0={response.status_code}, 2.5={response_25.status_code}"}

        current = data.get("current", {})
        daily = data.get("daily", [])

        # Prepare structured forecast: today + next 7 days (total up to 8 entries)
        daily_forecast = []
        for day in daily[:8]:
            day_info = {
                "date": datetime.fromtimestamp(day.get("dt", 0)).strftime("%a, %d %b %Y"),
                "min": round(day.get("temp", {}).get("min", 0), 1) if day.get("temp") else None,
                "max": round(day.get("temp", {}).get("max", 0), 1) if day.get("temp") else None,
                "humidity": day.get("humidity"),
                "condition": (day.get("weather", [{}])[0].get("description") or "").title(),
            }
            daily_forecast.append(day_info)

        current_info = {
            "time": datetime.fromtimestamp(current.get("dt", 0)).strftime("%a, %d %b %Y %H:%M"),
            "temp": round(current.get("temp", 0), 1) if current else None,
            "feels_like": round(current.get("feels_like", 0), 1) if current else None,
            "humidity": current.get("humidity"),
            "condition": (current.get("weather", [{}])[0].get("description") or "").title(),
        }

        return {
            "location": geo.get("display_name", city),
            "current": current_info,
            "daily": daily_forecast,
        }
    except Exception as e:
        return {"error": str(e)}

# ----------------- Streamlit App -----------------
st.set_page_config(page_title="Weather App", page_icon="🌤", layout="centered")

st.title("🌤 Simple Weather App")

city = st.text_input("Enter your city", "Kochi")

if st.button("Get Weather"):
    # Current weather (fallback)
    weather = get_weather(city)
    # 7-day forecast
    forecast = get_forecast(city)

    if "error" in weather and "error" in forecast:
        st.error(weather.get("error") or forecast.get("error"))
    else:
        # Header
        st.subheader(f"Location: {forecast.get('location', weather.get('city', city))}")

        # Current conditions preferred from One Call, fallback to current endpoint
        if "error" not in forecast and forecast.get("current"):
            current = forecast["current"]
            st.success(f"Current • {current['time']}")
            st.write(f"🌡 Temperature: {current['temp']} °C")
            st.write(f"🤔 Feels like: {current['feels_like']} °C")
            st.write(f"💧 Humidity: {current['humidity']} %")
            st.write(f"☁ Condition: {current['condition']}")
        elif "error" not in weather:
            st.success(f"Current • {weather['city']}")
            st.write(f"🌡 Temperature: {weather['temp']} °C")
            st.write(f"🤔 Feels like: {weather['feels_like']} °C")
            st.write(f"💧 Humidity: {weather['humidity']} %")
            st.write(f"☁ Condition: {weather['condition']}")

        # 7+ days forecast list
        if "error" not in forecast and forecast.get("daily"):
            st.subheader("7-Day Forecast")
            for idx, day in enumerate(forecast["daily"]):
                label = "Today" if idx == 0 else day["date"]
                with st.expander(f"{label} — {day['condition']}"):
                    st.write(f"🌡 Max: {day['max']} °C • Min: {day['min']} °C")
                    st.write(f"💧 Humidity: {day['humidity']} %")



